"""Tests for the signer answer of a deployed contract, read from its whole source set."""

from __future__ import annotations

import time
from typing import Any

import pytest

from deployed.audit import (
    build_address_report,
    scan_deployed_contract,
    scan_verified_contract,
)
from deployed.sourcify import Reply, VerifiedContract, contract_url
from scanner.functions import (
    CONTRACT,
    INTERFACE,
    LIBRARY,
    ContainerScope,
    find_containers,
    find_functions,
)
from scanner.lexer import prepare_source_for_scan
from scanner.limits import MAX_NOTE_NAME_CHARS
from scanner.signer_support import (
    CALLEE_DECIDES,
    CALLERS_UNKNOWN,
    CONTRACT_ONLY,
    KEY_ONLY,
    KEY_OR_CONTRACT,
    NOT_APPLICABLE,
    NOT_ASSESSED,
    NOT_REACHED,
    assess_signer_support_in_set,
)
from scanner.source_set import (
    DeployedSetScan,
    scan_deployed_source_set,
    scan_solidity_source_set,
)
from schemas.audit_schema import SignerSupport

TIME_BUDGET_SECONDS = 5.0
ADDRESS = "0x" + "dd" * 20

RECOVER = "require(ecrecover(h, v, r, s) == owner);"
ASK = "require(IERC1271(owner).isValidSignature(h, sig) == MAGIC);"

KEY_LIBRARY = (
    "library Keys {\n"
    "    function recover(bytes32 h) internal view returns (bool) {\n"
    f"        {RECOVER}\n"
    "    }\n"
    "}\n"
)
ASK_LIBRARY = (
    "library Asks {\n"
    "    function ask(bytes32 h, bytes memory sig) internal view returns (bool) {\n"
    f"        {ASK}\n"
    "    }\n"
    "}\n"
)


def _scan(sources: dict[str, str], contract: str) -> DeployedSetScan:
    return scan_deployed_source_set(sources, contract)


def _answers(sources: dict[str, str], contract: str) -> list[tuple[str, int, str]]:
    """``(source, line, support)`` of each finding, answered from ``contract``."""
    return [
        (str(item["file_path"]), int(item["line_number"]), str(item["signer_support"]))
        for item in _scan(sources, contract).findings
    ]


def _notes(sources: dict[str, str], contract: str) -> list[str]:
    return [str(item["signer_note"]) for item in _scan(sources, contract).findings]


# --- Calls across sources ----------------------------------------------------------------------


def test_helper_in_another_source_is_reached_from_an_entry_point() -> None:
    sources = {
        "Keys.sol": KEY_LIBRARY,
        "Token.sol": (
            'import "./Keys.sol";\n'
            "contract Token {\n"
            "    function permit(bytes32 h) external { Keys.recover(h); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [("Keys.sol", 3, KEY_ONLY)]
    assert _notes(sources, "Token") == [
        "Recovers the signer of a secp256k1 signature. Function permit reaches this line and "
        "no ERC-1271 check: a contract account cannot be the signer this line recovers."
    ]


def test_same_helper_scanned_as_a_file_on_its_own_has_unknown_callers() -> None:
    (finding,) = scan_solidity_source_set({"Keys.sol": KEY_LIBRARY})
    assert finding["signer_support"] == CALLERS_UNKNOWN


def test_helpers_that_every_entry_point_reaches_together_accept_either() -> None:
    """The shape of a token whose own checker library calls a recover library."""
    sources = {
        "Keys.sol": KEY_LIBRARY,
        "Asks.sol": ASK_LIBRARY,
        "Checker.sol": (
            "library Checker {\n"
            "    function isValid(bytes32 h, bytes memory sig) internal view returns (bool) {\n"
            "        if (owner.code.length == 0) return Keys.recover(h);\n"
            "        return Asks.ask(h, sig);\n"
            "    }\n"
            "}\n"
        ),
        "Token.sol": (
            "contract Token {\n"
            "    function permit(bytes32 h, bytes memory sig) external {\n"
            "        require(Checker.isValid(h, sig));\n"
            "    }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [
        ("Asks.sol", 3, KEY_OR_CONTRACT),
        ("Keys.sol", 3, KEY_OR_CONTRACT),
    ]
    assert _notes(sources, "Token") == [
        "Asks the signer contract through ERC-1271. Every external or public function of "
        "Token that reaches this line also reaches a key recovery.",
        "Recovers the signer of a secp256k1 signature. Every external or public function of "
        "Token that reaches this line also reaches an ERC-1271 check.",
    ]


def test_check_of_the_other_kind_in_another_source_is_not_given_a_line() -> None:
    sources = {
        "Asks.sol": ASK_LIBRARY,
        "Token.sol": (
            "contract Token {\n"
            "    function permit(bytes32 h, bytes memory sig) external {\n"
            "        if (owner.code.length > 0) { Asks.ask(h, sig); return; }\n"
            f"        {RECOVER}\n"
            "    }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [
        ("Asks.sol", 3, KEY_OR_CONTRACT),
        ("Token.sol", 4, KEY_OR_CONTRACT),
    ]
    assert _notes(sources, "Token")[1] == (
        "Recovers the signer of a secp256k1 signature. Function permit also reaches an "
        "ERC-1271 check in another source. Function permit tests an account's code before "
        "the key recovery and the ERC-1271 check."
    )


def test_entry_point_with_only_a_key_is_named_beside_one_with_both() -> None:
    sources = {
        "Keys.sol": KEY_LIBRARY,
        "Asks.sol": ASK_LIBRARY,
        "Token.sol": (
            "contract Token {\n"
            "    function both(bytes32 h, bytes memory sig) external {\n"
            "        Keys.recover(h); Asks.ask(h, sig);\n"
            "    }\n"
            "    function old(bytes32 h) external { Keys.recover(h); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [
        ("Asks.sol", 3, KEY_OR_CONTRACT),
        ("Keys.sol", 3, KEY_ONLY),
    ]
    assert "Function old reaches this line" in _notes(sources, "Token")[1]


# --- Which functions are entry points --------------------------------------------------------


IMPORTED_TOKEN = (
    "abstract contract ERC20 {\n"
    "    function permit(bytes32 h) public virtual {\n"
    f"        {RECOVER}\n"
    "    }\n"
    "}\n"
)


def test_contract_that_is_imported_and_not_inherited_is_not_an_entry_point() -> None:
    sources = {
        "ERC20.sol": IMPORTED_TOKEN,
        "Vault.sol": (
            'import "./ERC20.sol";\n'
            "contract Vault {\n"
            "    function deposit(ERC20 token) external { token.transferFrom(a, b, 1); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Vault") == [("ERC20.sol", 3, NOT_REACHED)]
    assert _notes(sources, "Vault") == [
        "Recovers the signer of a secp256k1 signature in function permit. No external or "
        "public function of Vault, or of a contract it inherits, reaches it."
    ]


def test_call_to_another_contract_is_not_followed_into_a_contract_of_the_set() -> None:
    sources = {
        "ERC20.sol": IMPORTED_TOKEN,
        "Router.sol": (
            "contract Router {\n"
            "    function selfPermit(ERC20 token, bytes32 h) external { token.permit(h); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Router") == [("ERC20.sol", 3, NOT_REACHED)]


def test_inherited_contract_is_an_entry_point() -> None:
    sources = {
        "ERC20.sol": IMPORTED_TOKEN,
        "Token.sol": "contract Token is ERC20 {\n    function mint() external {}\n}\n",
    }
    assert _answers(sources, "Token") == [("ERC20.sol", 3, KEY_ONLY)]


def test_contract_inherited_through_another_is_an_entry_point() -> None:
    sources = {
        "ERC20.sol": IMPORTED_TOKEN,
        "Middle.sol": "abstract contract Middle is ERC20 {}\n",
        "Token.sol": "contract Token is Ownable, Middle {}\n",
    }
    assert _answers(sources, "Token") == [("ERC20.sol", 3, KEY_ONLY)]
    assert _answers(sources, "Middle") == [("ERC20.sol", 3, KEY_ONLY)]
    assert _answers(sources, "ERC20") == [("ERC20.sol", 3, KEY_ONLY)]


@pytest.mark.parametrize(
    "bases",
    [
        "ERC20",
        "Ownable(msg.sender), ERC20",
        "ERC20, Ownable(msg.sender)",
        "Tokens.ERC20",
        "Tokens . ERC20 , Other",
        'Ownable(address(uint160(1))), Tokens.ERC20("a", "b")',
        "\n    Ownable,\n    ERC20\n",
    ],
)
def test_base_is_read_however_the_list_is_written(bases: str) -> None:
    sources = {"ERC20.sol": IMPORTED_TOKEN, "Token.sol": f"contract Token is {bases} {{}}\n"}
    assert _answers(sources, "Token") == [("ERC20.sol", 3, KEY_ONLY)]


@pytest.mark.parametrize(
    "header", ["contract Token", "contract Token is Other", "contract Tokenis ERC20"]
)
def test_contract_that_does_not_name_the_base_does_not_inherit_it(header: str) -> None:
    sources = {"ERC20.sol": IMPORTED_TOKEN, "Token.sol": f"{header} {{}}\n"}
    name = header.split()[1]
    assert _answers(sources, name) == [("ERC20.sol", 3, NOT_REACHED)]


def test_every_contract_of_the_deployed_name_counts() -> None:
    sources = {
        "a/Token.sol": (
            f"contract Token {{\n    function one(bytes32 h) external {{ {RECOVER} }}\n}}\n"
        ),
        "b/Token.sol": (
            "contract Token {\n"
            f"    function two(bytes32 h, bytes memory sig) external {{ {ASK} }}\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [
        ("a/Token.sol", 2, KEY_ONLY),
        ("b/Token.sol", 2, CONTRACT_ONLY),
    ]


def test_inheritance_that_goes_round_in_a_circle_ends() -> None:
    sources = {
        "A.sol": f"contract A is B {{\n    function f(bytes32 h) external {{ {RECOVER} }}\n}}\n",
        "B.sol": "contract B is C {}\n",
        "C.sol": "contract C is A {}\n",
    }
    for name in ("A", "B", "C"):
        assert _answers(sources, name) == [("A.sol", 2, KEY_ONLY)]


# --- Overrides ---------------------------------------------------------------------------------


def _overridden(derived_function: str) -> dict[str, str]:
    return {
        "Base.sol": (
            "contract Base {\n"
            "    function permit(address owner, bytes32 h) public virtual {\n"
            f"        {RECOVER}\n"
            "    }\n"
            "}\n"
        ),
        "Token.sol": f"contract Token is Base {{\n    {derived_function}\n}}\n",
    }


@pytest.mark.parametrize(
    "derived",
    [
        "function permit(address owner, bytes32 h) public override { done = true; }",
        "function permit(address o, bytes32 digest) public override { done = true; }",
        "function permit(address payable owner, bytes32 h) public override { done = true; }",
        "function permit(address, bytes32) public override { done = true; }",
        "function permit(\n        address owner,\n        bytes32 h\n    ) public override { }",
    ],
)
def test_function_overridden_with_the_same_parameter_types_is_not_an_entry_point(
    derived: str,
) -> None:
    assert _answers(_overridden(derived), "Token") == [("Base.sol", 3, NOT_REACHED)]


@pytest.mark.parametrize(
    "derived",
    [
        "function permit(address owner, bytes memory sig) public { done = true; }",
        "function permit(address owner) public { done = true; }",
        "function permit(address owner, bytes32 h, uint8 v) public { done = true; }",
        "function permit() public { done = true; }",
        "function permitAll(address owner, bytes32 h) public { done = true; }",
        "function permit(address owner, bytes32[] memory h) public { done = true; }",
    ],
)
def test_function_with_other_parameters_or_another_name_does_not_override(derived: str) -> None:
    assert _answers(_overridden(derived), "Token") == [("Base.sol", 3, KEY_ONLY)]


def test_overridden_function_is_reached_through_super() -> None:
    sources = _overridden(
        "function permit(address owner, bytes32 h) public override { super.permit(owner, h); }"
    )
    assert _answers(sources, "Token") == [("Base.sol", 3, KEY_ONLY)]
    assert "Function permit reaches this line" in _notes(sources, "Token")[0]


def test_override_in_a_contract_that_is_not_inherited_does_not_count() -> None:
    sources = _overridden("function mint() external {}")
    sources["Other.sol"] = (
        "contract Other {\n    function permit(address owner, bytes32 h) public { }\n}\n"
    )
    assert _answers(sources, "Token") == [("Base.sol", 3, KEY_ONLY)]


def test_the_deployed_base_itself_keeps_its_function() -> None:
    sources = _overridden("function permit(address owner, bytes32 h) public override { }")
    assert _answers(sources, "Base") == [("Base.sol", 3, KEY_ONLY)]


def test_constructor_of_an_inherited_contract_stays_an_entry_point() -> None:
    sources = {
        "Base.sol": f"contract Base {{\n    constructor(bytes32 h) {{ {RECOVER} }}\n}}\n",
        "Token.sol": "contract Token is Base {\n    constructor(bytes32 h) Base(h) {}\n}\n",
    }
    assert _answers(sources, "Token") == [("Base.sol", 2, KEY_ONLY)]
    assert "The constructor reaches this line" in _notes(sources, "Token")[0]


def test_fallback_of_an_inherited_contract_is_overridden_by_a_nearer_one() -> None:
    sources = {
        "Base.sol": f"contract Base {{\n    fallback() external virtual {{ {RECOVER} }}\n}}\n",
        "Token.sol": "contract Token is Base {\n    fallback() external override {}\n}\n",
    }
    assert _answers(sources, "Token") == [("Base.sol", 2, NOT_REACHED)]
    del sources["Token.sol"]
    sources["Token.sol"] = "contract Token is Base {}\n"
    assert _answers(sources, "Token") == [("Base.sol", 2, KEY_ONLY)]


# --- Libraries -----------------------------------------------------------------------------------


def test_deployed_library_is_entered_through_its_external_functions() -> None:
    sources = {
        "Lib.sol": (
            "library Verifier {\n"
            f"    function verify(bytes32 h) external view {{ {RECOVER} }}\n"
            f"    function hidden(bytes32 h) internal view {{ {RECOVER} }}\n"
            "}\n"
        )
    }
    assert _answers(sources, "Verifier") == [("Lib.sol", 2, KEY_ONLY), ("Lib.sol", 3, NOT_REACHED)]


def test_external_function_of_a_library_that_is_not_deployed_is_not_an_entry_point() -> None:
    sources = {
        "Lib.sol": (
            "library Verifier {\n"
            f"    function verify(bytes32 h) external view {{ {RECOVER} }}\n"
            "}\n"
        ),
        "Token.sol": "contract Token {\n    function mint() external {}\n}\n",
    }
    assert _answers(sources, "Token") == [("Lib.sol", 2, NOT_REACHED)]


def test_library_with_the_name_of_an_inherited_contract_is_not_an_entry_point() -> None:
    """Inheritance is read by name, and a library can share the name of a base contract."""
    sources = {
        "Lib.sol": (
            f"library Base {{\n    function verify(bytes32 h) external view {{ {RECOVER} }}\n}}\n"
        ),
        "Token.sol": "contract Token is Base {\n    function mint() external {}\n}\n",
    }
    assert _answers(sources, "Token") == [("Lib.sol", 2, NOT_REACHED)]


def test_interface_of_the_deployed_name_has_no_entry_points() -> None:
    sources = {
        "I.sol": "interface Token { function permit(bytes32 h) external; }\n",
        "Keys.sol": KEY_LIBRARY,
    }
    assert _answers(sources, "Token") == [("Keys.sol", 3, NOT_REACHED)]


# --- When the contract cannot be found -----------------------------------------------------------


def test_contract_name_that_no_source_declares_leaves_the_answers_of_each_file() -> None:
    sources = {"Keys.sol": KEY_LIBRARY, "Token.sol": "contract Token {}\n"}
    scan = _scan(sources, "Missing")
    assert scan.contract_found is False
    assert [item["signer_support"] for item in scan.findings] == [CALLERS_UNKNOWN]
    assert scan.findings == scan_solidity_source_set(sources)


@pytest.mark.parametrize(
    "name", ["", "To ken", "Token;", "1Token", "Token\n", "Töken", "Token.Inner", "\x1b[31m"]
)
def test_contract_name_that_is_not_an_identifier_is_never_found(name: str) -> None:
    sources = {
        "Token.sol": f"contract Token {{\n    function f(bytes32 h) external {{ {RECOVER} }}\n}}\n"
    }
    scan = _scan(sources, name)
    assert scan.contract_found is False
    assert [item["signer_support"] for item in scan.findings] == [KEY_ONLY]
    assert all(name not in str(item["signer_note"]) or not name for item in scan.findings)


@pytest.mark.parametrize("name", ["", "To ken", "Token;", "Token.Inner", "\x1b[31m"])
def test_name_that_is_not_an_identifier_is_treated_as_a_name_no_source_declares(name: str) -> None:
    sources = {"Keys.sol": KEY_LIBRARY, "Token.sol": "contract Token {}\n"}
    assert _scan(sources, name) == _scan(sources, "Missing")


@pytest.mark.parametrize(
    "order",
    [
        ["A.sol", "B.sol", "Keys.sol", "Token.sol"],
        ["Token.sol", "Keys.sol", "B.sol", "A.sol"],
        ["B.sol", "Token.sol", "A.sol", "Keys.sol"],
    ],
)
def test_entry_point_named_in_a_note_does_not_depend_on_the_order_sources_arrive(
    order: list[str],
) -> None:
    """Two bases at the same distance both reach the line: the first source by name is named."""
    texts = {
        "A.sol": (
            'import "./Keys.sol";\n'
            "contract A { function alpha(bytes32 h) external { Keys.recover(h); } }\n"
        ),
        "B.sol": (
            'import "./Keys.sol";\n'
            "contract B { function beta(bytes32 h) external { Keys.recover(h); } }\n"
        ),
        "Keys.sol": KEY_LIBRARY,
        "Token.sol": 'import "./A.sol";\nimport "./B.sol";\ncontract Token is B, A {}\n',
    }
    sources = {name: texts[name] for name in order}
    assert _answers(sources, "Token") == [("Keys.sol", 3, KEY_ONLY)]
    (note,) = _notes(sources, "Token")
    assert "Function alpha reaches this line" in note
    assert "beta" not in note


def test_set_without_a_key_or_contract_check_needs_no_contract() -> None:
    sources = {
        "Math.sol": (
            "contract Math {\n"
            "    function pow(bytes memory input) external { address(0x05).staticcall(input); }\n"
            "}\n"
        )
    }
    scan = _scan(sources, "Missing")
    assert scan.contract_found is True
    assert [item["signer_support"] for item in scan.findings] == [NOT_APPLICABLE]


def test_set_without_findings_is_found_and_empty() -> None:
    assert _scan({"A.sol": "contract A {}\n"}, "A") == DeployedSetScan(
        findings=[], contract_found=True
    )


def test_check_outside_every_function_is_not_assessed_in_a_set() -> None:
    sources = {"Token.sol": "contract Token {\n    address signer = ecrecover(h, v, r, s);\n}\n"}
    assert _answers(sources, "Token") == [("Token.sol", 2, NOT_ASSESSED)]


def test_long_contract_name_is_cut_in_the_note() -> None:
    name = "T" * (MAX_NOTE_NAME_CHARS * 3)
    sources = {"Keys.sol": KEY_LIBRARY, "Token.sol": f"contract {name} {{}}\n"}
    (note,) = _notes(sources, name)
    assert f"function of {'T' * MAX_NOTE_NAME_CHARS}..., or of a contract" in note


# --- Reach is asked before any other answer ----------------------------------------------------

UNREACHED = "No external or public function of Token, or of a contract it inherits, reaches it."

BOTH_LIBRARY = (
    "library Both {\n"
    "    function ok(address owner, bytes32 h, bytes memory sig) internal view {\n"
    f"        {RECOVER}\n"
    f"        {ASK}\n"
    "    }\n"
    "}\n"
)
EITHER_LIBRARY = (
    "library Either {\n"
    "    function check(address a, bytes32 h, bytes memory sig) internal view returns (bool) {\n"
    "        return SignatureChecker.isValidSignatureNow(a, h, sig);\n"
    "    }\n"
    "}\n"
)
FORWARD_LIBRARY = (
    "library Forward {\n"
    "    function pull(IERC20Permit t, address o, uint8 v, bytes32 r, bytes32 s) internal {\n"
    "        t.permit(o, address(this), 1, 2, v, r, s);\n"
    "    }\n"
    "}\n"
)


def _token(body: str = "") -> str:
    return f"contract Token {{\n    function act(bytes32 h) external {{ {body} }}\n}}\n"


def test_function_holding_both_kinds_that_no_entry_point_reaches_is_not_reached() -> None:
    """Pilot survey: solady's checker library, compiled in and never called."""
    sources = {"Both.sol": BOTH_LIBRARY, "Token.sol": _token()}
    assert _answers(sources, "Token") == [
        ("Both.sol", 3, NOT_REACHED),
        ("Both.sol", 4, NOT_REACHED),
    ]
    assert _notes(sources, "Token") == [
        f"Recovers the signer of a secp256k1 signature in library function ok. {UNREACHED}",
        f"Asks the signer contract through ERC-1271 in library function ok. {UNREACHED}",
    ]


def test_function_holding_both_kinds_that_an_entry_point_reaches_accepts_either() -> None:
    sources = {"Both.sol": BOTH_LIBRARY, "Token.sol": _token("Both.ok(a, h, sig);")}
    assert _answers(sources, "Token") == [
        ("Both.sol", 3, KEY_OR_CONTRACT),
        ("Both.sol", 4, KEY_OR_CONTRACT),
    ]
    order = (
        " Library function ok tries the key first: the key recovery comes before the ERC-1271 "
        "check, and no test of an account's code comes before it."
    )
    assert _notes(sources, "Token") == [
        "Recovers the signer of a secp256k1 signature. Library function ok also holds an "
        "ERC-1271 check (line 4)." + order,
        "Asks the signer contract through ERC-1271. Library function ok also holds a key "
        "recovery (line 3)." + order,
    ]


def test_call_to_a_checker_of_either_kind_that_no_entry_point_reaches_is_not_reached() -> None:
    sources = {"Either.sol": EITHER_LIBRARY, "Token.sol": _token()}
    assert _answers(sources, "Token") == [("Either.sol", 3, NOT_REACHED)]
    assert _notes(sources, "Token") == [
        "Calls a checker that accepts a key holder or a contract signer in library function "
        f"check. {UNREACHED}"
    ]


def test_call_to_a_checker_of_either_kind_that_an_entry_point_reaches_accepts_either() -> None:
    sources = {"Either.sol": EITHER_LIBRARY, "Token.sol": _token("Either.check(a, h, sig);")}
    assert _answers(sources, "Token") == [("Either.sol", 3, KEY_OR_CONTRACT)]
    assert _notes(sources, "Token") == [
        "The called code accepts a secp256k1 signature from a key holder, or asks a contract "
        "signer through ERC-1271."
    ]


def test_forwarded_signature_that_no_entry_point_reaches_is_not_reached() -> None:
    """Pilot survey: a permit helper of a token library that the contract never uses."""
    sources = {"Forward.sol": FORWARD_LIBRARY, "Token.sol": _token()}
    assert _answers(sources, "Token") == [("Forward.sol", 3, NOT_REACHED)]
    assert _notes(sources, "Token") == [
        f"Passes v, r and s to another contract in library function pull. {UNREACHED}"
    ]


def test_forwarded_signature_that_an_entry_point_reaches_is_decided_by_the_callee() -> None:
    sources = {"Forward.sol": FORWARD_LIBRARY, "Token.sol": _token("Forward.pull(t, o, v, r, s);")}
    assert _answers(sources, "Token") == [("Forward.sol", 3, CALLEE_DECIDES)]
    assert _notes(sources, "Token") == [
        "Passes v, r and s to another contract, which decides how to check them. The three "
        "values hold one 65-byte signature."
    ]


def test_line_reached_through_a_helper_of_the_contract_is_reached() -> None:
    sources = {
        "Either.sol": EITHER_LIBRARY,
        "Token.sol": (
            "contract Token {\n"
            "    function act(bytes32 h) external { _check(h); }\n"
            "    function _check(bytes32 h) internal { Either.check(a, h, sig); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [("Either.sol", 3, KEY_OR_CONTRACT)]


def test_line_reached_only_from_a_contract_that_is_not_inherited_is_not_reached() -> None:
    sources = {
        "Either.sol": EITHER_LIBRARY,
        "Forward.sol": FORWARD_LIBRARY,
        "Other.sol": (
            "contract Other {\n"
            "    function act(bytes32 h) external {\n"
            "        Either.check(a, h, sig);\n"
            "        Forward.pull(t, o, v, r, s);\n"
            "    }\n"
            "}\n"
        ),
        "Token.sol": _token(),
    }
    assert _answers(sources, "Token") == [
        ("Either.sol", 3, NOT_REACHED),
        ("Forward.sol", 3, NOT_REACHED),
    ]
    assert _answers(sources, "Other") == [
        ("Either.sol", 3, KEY_OR_CONTRACT),
        ("Forward.sol", 3, CALLEE_DECIDES),
    ]


def test_each_line_is_asked_about_reach_on_its_own() -> None:
    sources = {
        "Keys.sol": KEY_LIBRARY,
        "Either.sol": EITHER_LIBRARY,
        "Forward.sol": FORWARD_LIBRARY,
        "Token.sol": _token("Either.check(a, h, sig);"),
    }
    assert _answers(sources, "Token") == [
        ("Either.sol", 3, KEY_OR_CONTRACT),
        ("Forward.sol", 3, NOT_REACHED),
        ("Keys.sol", 3, NOT_REACHED),
    ]


def test_line_in_an_entry_point_itself_is_reached() -> None:
    sources = {
        "Token.sol": (
            "contract Token {\n"
            "    function act(address a, bytes32 h, bytes memory sig) external {\n"
            "        SignatureChecker.isValidSignatureNow(a, h, sig);\n"
            "    }\n"
            "    function pull(IERC20Permit t, address o, uint8 v, bytes32 r, bytes32 s) public {\n"
            "        t.permit(o, address(this), 1, 2, v, r, s);\n"
            "    }\n"
            "}\n"
        )
    }
    assert _answers(sources, "Token") == [
        ("Token.sol", 3, KEY_OR_CONTRACT),
        ("Token.sol", 6, CALLEE_DECIDES),
    ]


def test_call_to_a_checker_outside_every_function_keeps_its_answer() -> None:
    sources = {
        "Token.sol": (
            "contract Token {\n"
            "    bool ok = SignatureChecker.isValidSignatureNow(a, h, sig);\n"
            "    function act() external {}\n"
            "}\n"
        )
    }
    assert _answers(sources, "Token") == [("Token.sol", 2, KEY_OR_CONTRACT)]


def test_set_whose_only_lines_ask_about_reach_needs_the_contract() -> None:
    sources = {"Either.sol": EITHER_LIBRARY, "Forward.sol": FORWARD_LIBRARY}
    scan = _scan({**sources, "Token.sol": _token()}, "Missing")
    assert scan.contract_found is False
    assert [item["signer_support"] for item in scan.findings] == [KEY_OR_CONTRACT, CALLEE_DECIDES]
    assert scan.findings == scan_solidity_source_set({**sources, "Token.sol": _token()})


def test_interface_of_the_deployed_name_reaches_no_forwarded_signature() -> None:
    sources = {
        "Forward.sol": FORWARD_LIBRARY,
        "Token.sol": "interface Token { function act() external; }\n",
    }
    assert _answers(sources, "Token") == [("Forward.sol", 3, NOT_REACHED)]


# --- Overloads in a set: a call reaches the function with its number of arguments ---------------

RECOVER_OVERLOADS = (
    "library Sigs {\n"
    "    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal view {\n"
    f"        {RECOVER}\n"
    "    }\n"
    "    function recover(bytes32 h, bytes32 r, bytes32 vs) internal view {\n"
    f"        {RECOVER}\n"
    "    }\n"
    "    function recover(bytes32 h, bytes calldata sig) internal view {\n"
    f"        {RECOVER}\n"
    "    }\n"
    "    function isValid(address owner, bytes32 h, bytes calldata sig) internal view {\n"
    f"        {ASK}\n"
    "    }\n"
    "    function isValid(address owner, bytes32 h, bytes32 r, bytes32 vs) internal view {\n"
    f"        {ASK}\n"
    "    }\n"
    "}\n"
)


def _router(body: str) -> dict[str, str]:
    return {"Sigs.sol": RECOVER_OVERLOADS, "Token.sol": _token(body)}


def test_overload_that_is_not_the_one_called_is_not_reached() -> None:
    """Pilot survey: a router calls one ``recover`` of three, and one ``isValid`` of two."""
    sources = _router("Sigs.recover(h, r, vs); Sigs.isValid(maker, h, r, vs);")
    assert _answers(sources, "Token") == [
        ("Sigs.sol", 3, NOT_REACHED),
        ("Sigs.sol", 6, KEY_OR_CONTRACT),
        ("Sigs.sol", 9, NOT_REACHED),
        ("Sigs.sol", 12, NOT_REACHED),
        ("Sigs.sol", 15, KEY_OR_CONTRACT),
    ]


def test_each_overload_is_reached_by_a_call_with_its_number_of_arguments() -> None:
    sources = _router("Sigs.isValid(maker, h, sig);")
    assert _answers(sources, "Token") == [
        ("Sigs.sol", 3, NOT_REACHED),
        ("Sigs.sol", 6, NOT_REACHED),
        ("Sigs.sol", 9, NOT_REACHED),
        ("Sigs.sol", 12, CONTRACT_ONLY),
        ("Sigs.sol", 15, NOT_REACHED),
    ]
    sources = _router("Sigs.recover(h, sig);")
    assert _answers(sources, "Token") == [
        ("Sigs.sol", 3, NOT_REACHED),
        ("Sigs.sol", 6, NOT_REACHED),
        ("Sigs.sol", 9, KEY_ONLY),
        ("Sigs.sol", 12, NOT_REACHED),
        ("Sigs.sol", 15, NOT_REACHED),
    ]


def test_overload_called_on_a_value_is_the_one_with_one_more_parameter() -> None:
    """Pilot survey: ``signer.isValid(h, sig)`` through ``using`` has three parameters."""
    sources = {
        "Sigs.sol": RECOVER_OVERLOADS,
        "Token.sol": (
            "contract Token {\n"
            "    using Sigs for address;\n"
            "    function act(bytes32 h, bytes calldata sig) external { maker.isValid(h, sig); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [
        ("Sigs.sol", 3, NOT_REACHED),
        ("Sigs.sol", 6, NOT_REACHED),
        ("Sigs.sol", 9, NOT_REACHED),
        ("Sigs.sol", 12, CONTRACT_ONLY),
        ("Sigs.sol", 15, NOT_REACHED),
    ]


def test_inherited_overload_is_reached_only_by_a_call_with_its_number_of_arguments() -> None:
    sources = {
        "Base.sol": (
            "contract Base {\n"
            f"    function _check(bytes32 h) internal view {{ {RECOVER} }}\n"
            f"    function _check(bytes32 h, bytes memory sig) internal view {{ {ASK} }}\n"
            "}\n"
        ),
        "Token.sol": (
            "contract Token is Base {\n"
            "    function act(bytes32 h, bytes memory sig) external { _check(h, sig); }\n"
            "}\n"
        ),
    }
    assert _answers(sources, "Token") == [
        ("Base.sol", 2, NOT_REACHED),
        ("Base.sol", 3, CONTRACT_ONLY),
    ]


def test_overloads_with_the_same_number_of_parameters_are_all_reached() -> None:
    """The types of the arguments are not read, so a call fits every overload of its count."""
    sources = {
        "Sigs.sol": (
            "library Sigs {\n"
            f"    function check(bytes32 h) internal view {{ {RECOVER} }}\n"
            f"    function check(bytes memory sig) internal view {{ {ASK} }}\n"
            "}\n"
        ),
        "Token.sol": _token("Sigs.check(h);"),
    }
    assert _answers(sources, "Token") == [
        ("Sigs.sol", 2, KEY_OR_CONTRACT),
        ("Sigs.sol", 3, KEY_OR_CONTRACT),
    ]


# --- The function itself -----------------------------------------------------------------------


def _prepared(sources: dict[str, str]) -> dict[str, str]:
    return {name: prepare_source_for_scan(text) for name, text in sources.items()}


def test_answers_are_grouped_by_source_in_the_order_given() -> None:
    sources = _prepared(
        {
            "Keys.sol": KEY_LIBRARY,
            "Token.sol": (
                "contract Token {\n"
                "    function permit(bytes32 h) external { Keys.recover(h); }\n"
                "    function pow(bytes memory i) external { address(0x05).staticcall(i); }\n"
                "}\n"
            ),
        }
    )
    answers = assess_signer_support_in_set(
        sources, {"Token.sol": [(2, "0x05")], "Keys.sol": [(2, "ecrecover")]}, "Token"
    )
    assert answers is not None
    assert list(answers) == ["Token.sol", "Keys.sol"]
    assert [answer.support for answer in answers["Token.sol"]] == [NOT_APPLICABLE]
    assert [answer.support for answer in answers["Keys.sol"]] == [KEY_ONLY]


def test_missing_contract_gives_none() -> None:
    sources = _prepared({"Keys.sol": KEY_LIBRARY})
    assert assess_signer_support_in_set(sources, {"Keys.sol": [(2, "ecrecover")]}, "Token") is None


def test_set_without_findings_gives_no_answers() -> None:
    assert assess_signer_support_in_set(_prepared({"A.sol": "contract A {}\n"}), {}, "A") == {}


def test_source_set_scan_without_a_contract_is_what_it_was() -> None:
    """Regression guard: the per-file answers are not replaced unless a contract is named."""
    sources = {
        "Keys.sol": KEY_LIBRARY,
        "Token.sol": (
            "contract Token {\n    function permit(bytes32 h) external { Keys.recover(h); }\n}\n"
        ),
    }
    plain = scan_solidity_source_set(sources)
    assert [item["signer_support"] for item in plain] == [CALLERS_UNKNOWN]
    deployed = _scan(sources, "Token").findings
    keys = ("file_path", "line_number", "matched_pattern", "sink_line", "context_window")
    assert [{key: item[key] for key in keys} for item in deployed] == [
        {key: item[key] for key in keys} for item in plain
    ]


def test_not_reached_is_a_schema_value() -> None:
    assert SignerSupport(NOT_REACHED) is SignerSupport.NOT_REACHED


# --- The function table's new fields -----------------------------------------------------------


def _containers(source: str) -> list[tuple[str, str, tuple[str, ...]]]:
    return [
        (scope.name, scope.kind, scope.bases)
        for scope in find_containers(prepare_source_for_scan(source))
    ]


def test_containers_are_listed_with_their_names_kinds_and_bases() -> None:
    source = (
        "interface IThing { function f() external; }\n"
        "library Lib { function g() internal {} }\n"
        "abstract contract Base is IThing {}\n"
        'contract Token is Base, Ownable(msg.sender), Lib.Inner("x") { }\n'
    )
    assert _containers(source) == [
        ("IThing", INTERFACE, ()),
        ("Lib", LIBRARY, ()),
        ("Base", CONTRACT, ("IThing",)),
        ("Token", CONTRACT, ("Base", "Ownable", "Inner")),
    ]


@pytest.mark.parametrize(
    ("header", "bases"),
    [
        ("contract C", ()),
        ("contract C is", ()),
        ("contract C is A", ("A",)),
        ("contract C is A,", ("A",)),
        ("contract C is A B", ("A",)),
        ("contract C is A(", ()),
        ("contract C is A(1), B", ("A", "B")),
        ("contract C is A ( f(1, 2) ) , B", ("A", "B")),
        ("contract C is 1A", ()),
        ("contract Cis A", ()),
        ("contract C isA", ()),
        ("contract C is A, , B", ("A",)),
    ],
)
def test_bases_of_a_header_however_it_is_written(header: str, bases: tuple[str, ...]) -> None:
    found = _containers(f"{header} {{ }}\n")
    assert [scope[2] for scope in found] == ([bases] if found else [])
    if "(" not in header or ")" in header:
        assert found


def test_container_span_covers_its_body() -> None:
    source = "contract A { uint256 x; }\ncontract B { }\n"
    first, second = find_containers(source)
    assert isinstance(first, ContainerScope)
    assert source[first.start : first.end + 1] == "contract A { uint256 x; }"
    assert source[second.start : second.end + 1] == "contract B { }"


def _types(parameters: str) -> tuple[str, ...]:
    (scope,) = find_functions(f"contract C {{ function f({parameters}) public {{ }} }}")
    return scope.parameter_types


@pytest.mark.parametrize(
    ("parameters", "types"),
    [
        ("", ()),
        ("   ", ()),
        ("uint256 a", ("uint256",)),
        ("uint256", ("uint256",)),
        ("address owner, bytes32 h", ("address", "bytes32")),
        ("address payable owner", ("address",)),
        ("bytes memory sig, bytes calldata data", ("bytes", "bytes")),
        ("uint256[] memory a, uint8[2][] calldata b", ("uint256[]", "uint8[2][]")),
        ("uint256 [ ] memory a", ("uint256[]",)),
        ("Lib.Struct memory s, IERC20 token", ("Lib.Struct", "IERC20")),
        ("Lib . Struct memory s", ("Lib.Struct",)),
        ("mapping(address => uint256) storage m", ("mapping",)),
        ("function (uint256) external callback", ("function",)),
        ("uint256 a, , bytes32 b", ("uint256", "bytes32")),
        ("123 a", ("?",)),
    ],
)
def test_parameter_types_are_read_without_names_and_locations(
    parameters: str, types: tuple[str, ...]
) -> None:
    assert _types(parameters) == types


def test_function_records_the_name_of_its_container() -> None:
    source = (
        "function free() pure {}\n"
        "library Lib { function a() internal {} }\n"
        "contract Token { function b() public {} modifier m() { _; } }\n"
    )
    assert [(scope.name, scope.container_name) for scope in find_functions(source)] == [
        ("free", ""),
        ("a", "Lib"),
        ("b", "Token"),
        ("m", "Token"),
    ]


@pytest.mark.parametrize(
    ("source", "exposed", "entry"),
    [
        ("contract C { function f() external {} }", True, True),
        ("library L { function f() external {} }", True, False),
        ("library L { function f() public {} }", True, False),
        ("library L { function f() internal {} }", False, False),
        ("interface I { function f() external {} }", False, False),
        ("function f() pure {}", False, False),
        ("contract C { modifier m() { _; } }", False, False),
        ("contract C { function f() private {} }", False, False),
    ],
)
def test_exposed_and_entry_differ_only_for_a_library(
    source: str, exposed: bool, entry: bool
) -> None:
    (scope,) = find_functions(source)
    assert (scope.is_exposed, scope.is_entry) == (exposed, entry)


# --- A deployed contract's report ----------------------------------------------------------------


def _contract(name: str, sources: dict[str, str], main: str) -> VerifiedContract:
    return VerifiedContract(
        chain_id=1,
        address=ADDRESS,
        name=name,
        source_name=main,
        match="exact_match",
        sources=sources,
    )


VAULT_SOURCES = {
    "ERC20.sol": IMPORTED_TOKEN,
    "Vault.sol": (
        'import "./ERC20.sol";\n'
        "contract Vault {\n"
        f"    function claim(bytes32 h) external {{ {RECOVER} }}\n"
        "}\n"
    ),
}


def test_scanned_contract_answers_from_its_own_entry_points() -> None:
    item = scan_verified_contract(_contract("Vault", VAULT_SOURCES, "Vault.sol"))
    assert item.entry_points_found is True
    assert [(sink["file_path"], sink["signer_support"]) for sink in item.sinks] == [
        ("ERC20.sol", NOT_REACHED),
        ("Vault.sol", KEY_ONLY),
    ]
    assert item.unreached_sinks == 1


def test_scanned_contract_whose_name_is_not_declared_says_so() -> None:
    item = scan_verified_contract(_contract("Elsewhere", VAULT_SOURCES, "Vault.sol"))
    assert item.entry_points_found is False
    assert item.unreached_sinks == 0
    assert [sink["signer_support"] for sink in item.sinks] == [KEY_ONLY, KEY_ONLY]


def _server(name: str) -> Any:
    record = {
        "match": "exact_match",
        "chainId": "1",
        "address": ADDRESS,
        "sources": {path: {"content": text} for path, text in VAULT_SOURCES.items()},
        "compilation": {
            "language": "Solidity",
            "name": name,
            "fullyQualifiedName": f"Vault.sol:{name}",
            "compilerSettings": {},
        },
    }
    import json

    def get(url: str) -> Reply:
        assert url == contract_url(1, ADDRESS)
        return Reply(status=200, body=json.dumps(record).encode())

    return get


def test_report_summary_counts_the_sinks_the_contract_does_not_reach() -> None:
    report = build_address_report(scan_deployed_contract(ADDRESS, get=_server("Vault")))
    assert "2 sinks (1 in code its functions do not reach)." in report.summary
    assert "could not be identified" not in report.summary
    assert [finding.signer_support for finding in report.findings] == [
        SignerSupport.NOT_REACHED,
        SignerSupport.KEY_ONLY,
    ]


def test_report_summary_says_when_the_contract_was_not_found() -> None:
    report = build_address_report(scan_deployed_contract(ADDRESS, get=_server("Elsewhere")))
    assert report.summary.endswith(
        "2 sinks. Its own functions could not be identified, so each signer answer is for "
        "one source on its own."
    )


# --- Cost --------------------------------------------------------------------------------------


def _chain(length: int) -> dict[str, str]:
    sources = {
        f"C{index}.sol": (
            f"contract C{index} is C{index + 1} {{ function f{index}() external {{}} }}\n"
        )
        for index in range(length)
    }
    sources[f"C{length}.sol"] = (
        f"contract C{length} {{\n    function last(bytes32 h) external {{ {RECOVER} }}\n}}\n"
    )
    return sources


def _one_name(count: int) -> dict[str, str]:
    sources = {
        f"S{index}.sol": (
            f"contract S{index} {{ function f(bytes32 h) public "
            f"{{ f(h); S{(index + 1) % count}.f(h); }} }}\n"
        )
        for index in range(count)
    }
    sources["Sink.sol"] = (
        f"contract Sink is S0 {{\n    function f(bytes32 h) public {{ {RECOVER} }}\n}}\n"
    )
    return sources


SLOW_SETS: dict[str, tuple[dict[str, str], str, str]] = {
    "long-inheritance-chain": (_chain(1_900), "C0", KEY_ONLY),
    "one-name-in-every-source": (_one_name(1_900), "Sink", KEY_ONLY),
    "many-bases": (
        {
            "Token.sol": "contract Token is " + ", ".join(f"B{i}(1)" for i in range(400)) + " {}\n",
            **{
                f"B{i}.sol": f"contract B{i} {{ function g{i}() external {{}} }}\n"
                for i in range(400)
            },
            "Keys.sol": KEY_LIBRARY,
        },
        "Token",
        NOT_REACHED,
    ),
}


@pytest.mark.parametrize("name", sorted(SLOW_SETS))
def test_set_written_to_be_slow_is_answered_within_the_time_budget(name: str) -> None:
    sources, contract, expected = SLOW_SETS[name]
    started = time.perf_counter()
    scan = scan_deployed_source_set(sources, contract)
    elapsed = time.perf_counter() - started
    assert elapsed < TIME_BUDGET_SECONDS, f"{name} took {elapsed:.2f}s"
    assert scan.contract_found is True
    assert [item["signer_support"] for item in scan.findings] == [expected]
