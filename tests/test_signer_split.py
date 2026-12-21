"""Tests for two checks in one function that are about different signers.

A function that recovers one party's key and asks another party's contract
holds two checks, not two alternatives for one signer. The signer of each line
is read where the line names it as a plain name.
"""

from __future__ import annotations

import re
import time

import pytest

from scanner import brackets, signer_support
from scanner.limits import MAX_NOTE_NAME_CHARS
from scanner.signer_support import CONTRACT_ONLY, KEY_ONLY, KEY_OR_CONTRACT, NOT_REACHED
from scanner.sink_scanner import scan_solidity_source
from scanner.source_set import scan_deployed_source_set
from schemas.audit_schema import MAX_SIGNER_NOTE_CHARS

TIME_BUDGET_SECONDS = 5.0

HEAD = (
    "contract Registry {\n"
    "    struct Update { address signer; address target; }\n"
    "    function apply(Update calldata u, address a, address b, bytes32 h, bytes calldata sig,"
    " uint8 v, bytes32 r, bytes32 s) external {\n"
)
KEY_LINE = "require(ecrecover(h, v, r, s) == u.signer);"
ASK_LINE = "require(IERC1271(u.target).isValidSignature(h, sig) == MAGIC);"
EITHER = [KEY_OR_CONTRACT, KEY_OR_CONTRACT]
APART = [KEY_ONLY, CONTRACT_ONLY]


def _source(*lines: str) -> str:
    """One external function with ``lines`` as its body."""
    return HEAD + "".join(f"        {line}\n" for line in lines) + "    }\n}\n"


def _supports(source: str) -> list[str]:
    return [str(finding["signer_support"]) for finding in scan_solidity_source(source)]


def _notes(source: str) -> list[str]:
    return [str(finding["signer_note"]) for finding in scan_solidity_source(source)]


def _key(signer: str) -> str:
    return KEY_LINE.replace("u.signer", signer)


def _ask(signer: str) -> str:
    return ASK_LINE.replace("u.target", signer)


def _set_answers(sources: dict[str, str], contract: str) -> list[tuple[str, int, str]]:
    return [
        (str(item["file_path"]), int(item["line_number"]), str(item["signer_support"]))
        for item in scan_deployed_source_set(sources, contract).findings
    ]


def _set_notes(sources: dict[str, str], contract: str) -> dict[tuple[str, int], str]:
    return {
        (str(item["file_path"]), int(item["line_number"])): str(item["signer_note"])
        for item in scan_deployed_source_set(sources, contract).findings
    }


# --- The three lines the survey's checks by reading found wrong, in small form -------------------

UPDATES = (
    "contract Updates {\n"
    "    struct SignedUpdate { address signer; address target; bytes signature; }\n"
    "    mapping(address => mapping(address => bool)) public isUpdater;\n"
    "    function batchUpdate(SignedUpdate[] calldata updates) external {\n"
    "        for (uint256 i = 0; i < updates.length; i++) {\n"
    "            SignedUpdate calldata u = updates[i];\n"
    "            bytes32 digest = _hash(u.target);\n"
    "            if (u.signer == u.target) {\n"
    "                if (!SignatureCheckerLib.isValidERC1271SignatureNowCalldata("
    "u.target, digest, u.signature)) {\n"
    "                    revert NotAuthorized();\n"
    "                }\n"
    "            } else {\n"
    "                if (!isUpdater[u.target][u.signer]) revert NotAuthorized();\n"
    "                if (ECDSA.recoverCalldata(digest, u.signature) != u.signer) "
    "revert NotAuthorized();\n"
    "            }\n"
    "        }\n"
    "    }\n"
    "}\n"
)
ECDSA_LIBRARY = (
    "library ECDSA {\n"
    "    function recoverCalldata(bytes32 hash, bytes calldata signature) internal view"
    " returns (address result) {\n"
    "        assembly {\n"
    "            result := mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20))\n"
    "        }\n"
    "    }\n"
    "}\n"
)
CHECKER_LIBRARY = (
    "library SignatureCheckerLib {\n"
    "    function isValidERC1271SignatureNowCalldata(address signer, bytes32 hash,"
    " bytes calldata signature) internal view returns (bool) {\n"
    "        return IERC1271(signer).isValidSignature(hash, signature) == 0x1626ba7e;\n"
    "    }\n"
    "}\n"
)
UPDATE_SET = {
    "src/Updates.sol": UPDATES,
    "lib/ECDSA.sol": ECDSA_LIBRARY,
    "lib/SignatureCheckerLib.sol": CHECKER_LIBRARY,
}

ACCOUNT = (
    "contract Account {\n"
    "    function isValidSignature(bytes32 hash, bytes memory signature) external view"
    " returns (bytes4) {\n"
    "        address owner = Layout.get().owner;\n"
    "        if (owner == address(0)) {\n"
    "            Detail storage executionDetail =\n"
    "                Layout.get().details[IERC1271.isValidSignature.selector];\n"
    "            (bool success, bytes memory returnData) =\n"
    "                executionDetail.plugin.staticcall("
    "abi.encodeCall(IERC1271.isValidSignature, (hash, signature)));\n"
    "            return success ? abi.decode(returnData, (bytes4)) : bytes4(0);\n"
    "        } else {\n"
    "            if (SignatureChecker.isValidSignatureNow(owner, hash, signature)) {\n"
    "                return 0x1626ba7e;\n"
    "            }\n"
    "            return bytes4(0);\n"
    "        }\n"
    "    }\n"
    "}\n"
)
OPEN_CHECKER = (
    "library SignatureChecker {\n"
    "    function isValidSignatureNow(address signer, bytes32 hash, bytes memory signature)"
    " internal view returns (bool) {\n"
    "        (address recovered, ) = ECDSA.tryRecover(hash, signature);\n"
    "        if (recovered == signer) return true;\n"
    "        return IERC1271(signer).isValidSignature(hash, signature) == 0x1626ba7e;\n"
    "    }\n"
    "}\n"
)


def test_updater_key_beside_a_target_contract_in_one_file() -> None:
    assert _supports(UPDATES) == [CONTRACT_ONLY, KEY_ONLY]
    assert _notes(UPDATES) == [
        "Asks the signer contract through ERC-1271. Function batchUpdate has this check for "
        "u.target and a key recovery for u.signer, so the two are about different signers: "
        "only a contract signer can pass this line.",
        "Recovers the signer of a secp256k1 signature. Function batchUpdate has this check for "
        "u.signer and an ERC-1271 check for u.target, so the two are about different signers: "
        "a contract account cannot be the signer this line recovers.",
    ]


def test_updater_key_beside_a_target_contract_in_a_deployed_set() -> None:
    assert _set_answers(UPDATE_SET, "Updates") == [
        ("lib/ECDSA.sol", 4, KEY_ONLY),
        ("lib/SignatureCheckerLib.sol", 3, CONTRACT_ONLY),
        ("src/Updates.sol", 9, CONTRACT_ONLY),
        ("src/Updates.sol", 14, KEY_ONLY),
    ]
    notes = _set_notes(UPDATE_SET, "Updates")
    assert notes[("lib/ECDSA.sol", 4)] == (
        "Recovers the signer of a secp256k1 signature. Function batchUpdate reaches this line "
        "for u.signer and an ERC-1271 check for u.target, so the two are about different "
        "signers: a contract account cannot be the signer this line recovers."
    )
    assert notes[("lib/SignatureCheckerLib.sol", 3)] == (
        "Asks the signer contract through ERC-1271. Function batchUpdate reaches this line "
        "for u.target and a key recovery for u.signer, so the two are about different "
        "signers: only a contract signer can pass this line."
    )


def test_plugin_that_is_asked_beside_an_owner_checked_either_way_in_one_file() -> None:
    answers = [
        (int(finding["line_number"]), str(finding["signer_support"]))
        for finding in scan_solidity_source(ACCOUNT + OPEN_CHECKER)
    ]
    assert answers == [
        (8, CONTRACT_ONLY),
        (11, KEY_OR_CONTRACT),
        (20, KEY_OR_CONTRACT),
        (22, KEY_OR_CONTRACT),
    ]
    assert _notes(ACCOUNT + OPEN_CHECKER)[0] == (
        "Asks the signer contract through ERC-1271. Function isValidSignature has this check "
        "for executionDetail.plugin and a key recovery for owner, so the two are about "
        "different signers: only a contract signer can pass this line."
    )


def test_plugin_that_is_asked_beside_an_owner_checked_either_way_in_a_deployed_set() -> None:
    sources = {"src/Account.sol": ACCOUNT, "lib/SignatureChecker.sol": OPEN_CHECKER}
    assert _set_answers(sources, "Account") == [
        ("lib/SignatureChecker.sol", 3, KEY_OR_CONTRACT),
        ("lib/SignatureChecker.sol", 5, KEY_OR_CONTRACT),
        ("src/Account.sol", 8, CONTRACT_ONLY),
        ("src/Account.sol", 11, KEY_OR_CONTRACT),
    ]


# --- Each way a signer is read -------------------------------------------------------------------


def test_two_names_on_two_lines_are_two_signers() -> None:
    source = _source(KEY_LINE, ASK_LINE)
    assert _supports(source) == APART
    assert _notes(source) == [
        "Recovers the signer of a secp256k1 signature. Function apply has this check for "
        "u.signer and an ERC-1271 check for u.target, so the two are about different signers: "
        "a contract account cannot be the signer this line recovers.",
        "Asks the signer contract through ERC-1271. Function apply has this check for "
        "u.target and a key recovery for u.signer, so the two are about different signers: "
        "only a contract signer can pass this line.",
    ]


def test_one_name_on_both_lines_is_one_signer() -> None:
    source = _source(KEY_LINE, _ask("u.signer"))
    assert _supports(source) == EITHER
    order = (
        " Function apply tries the key first: the key recovery comes before the ERC-1271 "
        "check, and no test of an account's code comes before it."
    )
    assert _notes(source) == [
        "Recovers the signer of a secp256k1 signature. Function apply also holds an ERC-1271 "
        "check (line 5)." + order,
        "Asks the signer contract through ERC-1271. Function apply also holds a key recovery "
        "(line 4)." + order,
    ]


@pytest.mark.parametrize(
    "key_lines",
    [
        ["require(u.signer == ecrecover(h, v, r, s));"],
        ["require(ecrecover(h, v, r, s) != u.signer);"],
        ["if (ECDSA.recover(h, sig) != u.signer) revert();"],
        ["if (u . signer != ECDSA.recover(h, sig)) revert();"],
        ["require(ecrecover(h, v, r, s) == a);"],
        ["address got = ecrecover(h, v, r, s);", "require(got == u.signer);"],
        ["address got = ecrecover(h, v, r, s);", "require(u.signer == got);"],
        [
            "address got = ecrecover(h, v, r, s);",
            "require(got != address(0));",
            "require(got == u.signer);",
        ],
        ["(address got, ) = ECDSA.tryRecover(h, sig);", "require(got == u.signer);"],
        [
            "address got = ECDSA.recover(\n            h,\n            sig\n        );",
            "require(got == a);",
        ],
        # Another use of the recovered address that is not a comparison with it.
        [
            "address got = ecrecover(h, v, r, s);",
            "require(got == u.signer);",
            "require(limit == got.balance);",
        ],
    ],
)
def test_key_recovery_names_the_signer_it_is_compared_with(key_lines: list[str]) -> None:
    assert _supports(_source(*key_lines, ASK_LINE)) == APART


@pytest.mark.parametrize(
    "ask_line",
    [
        "require(u.target.isValidSignature(h, sig) == MAGIC);",
        "require(IERC1271( u . target ).isValidSignature(h, sig) == MAGIC);",
        "require(IERC1271(b).isValidSignature(h, sig) == MAGIC);",
        "(bool ok, ) = u.target.staticcall("
        "abi.encodeWithSelector(IERC1271.isValidSignature.selector, h, sig));",
        "(bool ok, ) = b.call(abi.encodeCall(IERC1271.isValidSignature, (h, sig)));",
        "require(SignatureChecker.isValidERC1271SignatureNow(u.target, h, sig));",
        "require(SignatureCheckerLib.isValidERC1271SignatureNowCalldata(u.target, h, sig));",
    ],
)
def test_contract_check_names_the_contract_it_asks(ask_line: str) -> None:
    assert _supports(_source(KEY_LINE, ask_line)) == APART


# --- Each case where a signer is not read --------------------------------------------------------


@pytest.mark.parametrize(
    "key_lines",
    [
        ["require(ecrecover(h, v, r, s) == owner());"],
        ["require(ecrecover(h, v, r, s) == owners[0]);"],
        ["require(owners[0] == ecrecover(h, v, r, s));"],
        ["require(owner() == ecrecover(h, v, r, s));"],
        ["require(ecrecover(h, v, r, s) == u.signer.owner());"],
        ["return ecrecover(h, v, r, s);"],
        ["require(ecrecover(h, v, r, s) == u.signer || ecrecover(h, v, r, s) == a);"],
        ["address got = ecrecover(h, v, r, s);", "got = a;", "require(got == u.signer);"],
        ["address got = ecrecover(h, v, r, s);", "require(got == u.signer || got == a);"],
        ["address got = ecrecover(h, v, r, s);", "require(got == owners[0]);"],
        ["address got = ecrecover(h, v, r, s);"],
        ["address got;", "got = ecrecover(h, v, r, s);", "got = a;", "require(got == a);"],
        ["require(_recovered(h, v, r, s) == u.signer && ecrecover(h, v, r, s) != address(0));"],
        # A name that follows a dot, a bracket or a call across white space is not plain.
        ["require(ecrecover(h, v, r, s) == u.signer .owner());"],
        ["require(ecrecover(h, v, r, s) == u.signer\n            .owner());"],
        ["require(ecrecover(h, v, r, s) == u.signer [0]);"],
        ["require(ecrecover(h, v, r, s) == u.signer ());"],
        ["require(orders[0] .maker == ecrecover(h, v, r, s));"],
        ["require(orders[0]\n            .maker == ecrecover(h, v, r, s));"],
        ["require(maker() .wallet == ecrecover(h, v, r, s));"],
        ["require(orders[0]. maker == ecrecover(h, v, r, s));"],
        ["require(orders[0].\n            maker == ecrecover(h, v, r, s));"],
        ["require(maker() . wallet == ecrecover(h, v, r, s));"],
        ["p .got = ecrecover(h, v, r, s);", "require(p.got == a);"],
        ["p. got = ecrecover(h, v, r, s);", "require(p. got == a);"],
        ["address got = ecrecover(h, v, r, s);", "require(orders[0]. maker == got);"],
    ],
)
def test_key_recovery_whose_signer_is_not_a_plain_name_keeps_its_answer(
    key_lines: list[str],
) -> None:
    assert _supports(_source(*key_lines, ASK_LINE)) == EITHER


@pytest.mark.parametrize(
    "ask_line",
    [
        "require(IERC1271(ownerOf(1)).isValidSignature(h, sig) == MAGIC);",
        "require(IERC1271(owners[0]).isValidSignature(h, sig) == MAGIC);",
        "require(IERC1271(address(uint160(b))).isValidSignature(h, sig) == MAGIC);",
        "require(this.isValidSignature(h, sig) == MAGIC);",
        "require(owners[0].isValidSignature(h, sig) == MAGIC);",
        "require(wallet().isValidSignature(h, sig) == MAGIC);",
        "require(orders[0] .maker.isValidSignature(h, sig) == MAGIC);",
        "require(orders[0]\n            .maker.isValidSignature(h, sig) == MAGIC);",
        "require(IERC1271(orders[0] .maker).isValidSignature(h, sig) == MAGIC);",
        "require(IERC1271(b).isValidSignature(h, sig) == "
        "IERC1271(u.target).isValidSignature(h, sig));",
        "require(IERC1271(b).isValidSignature(h, sig) == owners[0].isValidSignature(h, sig));",
        "require(SignatureChecker.isValidERC1271SignatureNow(owners[0], h, sig));",
    ],
)
def test_contract_check_whose_signer_is_not_a_plain_name_keeps_its_answer(ask_line: str) -> None:
    assert _supports(_source(KEY_LINE, ask_line)) == EITHER


@pytest.mark.parametrize(
    "ask_line",
    [
        "require(SignatureChecker.isValidERC1271SignatureNow(b, h, sig) || "
        "IERC1271(u.signer).isValidSignature(h, sig) == MAGIC);",
        "require(SignatureChecker.isValidERC1271SignatureNow(b, h, sig) && ok(u.signer.staticcall("
        "abi.encodeCall(IERC1271.isValidSignature, (h, sig)))));",
    ],
)
def test_checker_call_and_a_call_on_a_contract_in_one_line_are_not_read(ask_line: str) -> None:
    # The line may be about two signers, and the second is the one the key line names.
    assert _supports(_source(KEY_LINE, ask_line)) == [KEY_OR_CONTRACT] * 3


def test_two_checks_on_one_line_keep_their_answers() -> None:
    line = (
        "require(ecrecover(h, v, r, s) == u.signer || "
        "IERC1271(u.target).isValidSignature(h, sig) == MAGIC);"
    )
    assert _supports(_source(line)) == EITHER


def test_line_with_two_checks_keeps_a_separate_check_beside_it_together() -> None:
    line = (
        "require(ecrecover(h, v, r, s) == u.signer || "
        "IERC1271(u.target).isValidSignature(h, sig) == MAGIC);"
    )
    assert _supports(_source(line, _key("a"))) == [KEY_OR_CONTRACT] * 3
    assert _supports(_source(line, _ask("b"))) == [KEY_OR_CONTRACT] * 3


def test_third_line_for_the_same_signer_keeps_the_pair_together() -> None:
    source = _source(KEY_LINE, ASK_LINE, _ask("u.signer"))
    # u.target is only ever asked as a contract; u.signer may pass either way.
    assert _supports(source) == [KEY_OR_CONTRACT, CONTRACT_ONLY, KEY_OR_CONTRACT]


def test_one_line_that_cannot_be_read_keeps_every_check_of_the_other_kind_together() -> None:
    source = _source(KEY_LINE, ASK_LINE, _ask("owners[0]"))
    assert _supports(source) == [KEY_OR_CONTRACT, CONTRACT_ONLY, KEY_OR_CONTRACT]


# --- Local copies and names that do not keep one value ------------------------------------------


def test_local_copy_counts_as_the_name_it_copies() -> None:
    assert _supports(_source("address who = u.signer;", _key("who"), _ask("u.signer"))) == EITHER
    assert _supports(_source("address who = u.signer;", _key("who"), ASK_LINE)) == APART


def test_note_gives_the_name_a_copy_stands_for() -> None:
    notes = _notes(_source("address who = u.signer;", _key("who"), ASK_LINE))
    assert "has this check for u.signer and an ERC-1271 check for u.target" in notes[0]


def test_copy_of_a_whole_value_is_followed_to_its_fields() -> None:
    source = _source("Update memory p = u;", _key("p.signer"), _ask("u.signer"))
    assert _supports(source) == EITHER
    assert _supports(_source("Update memory p = u;", _key("p.signer"), ASK_LINE)) == APART


def _chain(steps: int) -> list[str]:
    lines = ["address w1 = u.signer;"]
    lines += [f"address w{step} = w{step - 1};" for step in range(2, steps + 1)]
    return lines


def test_copies_are_followed_for_a_few_steps() -> None:
    steps = signer_support._MAX_COPY_STEPS
    assert _supports(_source(*_chain(steps), _key(f"w{steps}"), _ask("u.signer"))) == EITHER
    assert _supports(_source(*_chain(steps), _key(f"w{steps}"), ASK_LINE)) == APART


def test_longer_chain_of_copies_is_not_read() -> None:
    steps = signer_support._MAX_COPY_STEPS + 1
    assert _supports(_source(*_chain(steps), _key(f"w{steps}"), ASK_LINE)) == EITHER


@pytest.mark.parametrize(
    "lines",
    [
        # A parameter given a new value.
        ["b = a;", _key("a"), _ask("b")],
        ["a = b;", _key("a"), _ask("b")],
        # Declared without a value and assigned later.
        ["address who;", "who = a;", _key("who"), ASK_LINE],
        # Assigned twice.
        ["address who = a;", "who = b;", _key("who"), ASK_LINE],
        ["address who = a;", "if (a == b) who = u.target;", _key("who"), ASK_LINE],
        # A field written.
        ["Update memory p = u;", "p.signer = p.target;", _key("p.signer"), _ask("p.target")],
        ["Update memory p = u;", "p . target = a;", _key("p.signer"), _ask("p.target")],
        # Written in a tuple, in assembly, or as a field in a tuple.
        ["(a, ) = pair();", _key("a"), ASK_LINE],
        ["(, a) = pair();", _key("a"), ASK_LINE],
        ["assembly { a := b }", _key("a"), _ask("b")],
        ["Update memory p = u;", "(p.signer, ) = pair();", _key("p.signer"), _ask("p.target")],
        # Assigned once, where it is not being declared.
        ["if (h == 0) {} else a = b;", _key("a"), ASK_LINE],
        ["assembly { let who := mload(0x40) }", _key("who"), ASK_LINE],
        # Declared in a tuple and assigned again.
        ["(address who, ) = pair();", "who = u.target;", _key("who"), ASK_LINE],
        ["(address who, ) = pair();", "(address who, ) = pair();", _key("who"), ASK_LINE],
    ],
)
def test_name_that_does_not_keep_one_value_is_not_read(lines: list[str]) -> None:
    assert _supports(_source(*lines)) == EITHER


@pytest.mark.parametrize(
    "lines",
    [
        ["address who = lookup(b);", _key("who"), ASK_LINE],
        ["(address who, ) = pair();", _key("who"), ASK_LINE],
        ["(bool ok, address who) = pair(b);", _key("who"), ASK_LINE],
        ["for (uint256 i = 0; i < 2; i++) {", _key("a"), _ask("b"), "}"],
        ["if (a == b) revert();", "if (u.signer != u.target) revert();", KEY_LINE, ASK_LINE],
        ["require(a >= b && a <= b);", _key("a"), _ask("b")],
    ],
)
def test_name_declared_once_or_only_compared_is_read(lines: list[str]) -> None:
    assert _supports(_source(*lines)) == APART


@pytest.mark.parametrize(
    "lines",
    [
        # The value of the local is worked out from the other signer's name.
        ["address who = lookup(u);", _key("who"), ASK_LINE],
        ["address who = address(uint160(u.raw));", _key("who"), ASK_LINE],
        ["address who = lookup(a);", _key("a"), _ask("who")],
        ["address who = lookup(b);", "address x = b;", _key("x"), _ask("who")],
        ["address wallet = wallets[a];", _key("a"), _ask("wallet")],
        ["(address who, ) = pair(u);", _key("who"), ASK_LINE],
        # A name declared in a tuple is not a copy, whatever stands after the equals sign.
        ["(address who, ) = u.signer;", _key("who"), ASK_LINE],
        # Through another local.
        ["bytes32 id = idOf(u);", "address who = lookup(id);", _key("who"), ASK_LINE],
        ["Update memory p = u;", "address who = lookup(p);", _key("who"), ASK_LINE],
        # Through a name that does not keep one value.
        ["bytes32 id;", "id = idOf(u);", "address who = lookup(id);", _key("who"), ASK_LINE],
    ],
)
def test_local_worked_out_from_the_other_signer_is_not_a_second_signer(lines: list[str]) -> None:
    assert _supports(_source(*lines)) == EITHER


def test_member_of_the_same_name_as_the_other_signer_is_not_its_value() -> None:
    # ``registry.b(...)`` calls a member called b; it does not read the parameter b.
    source = _source("address who = registry.b(h);", _key("who"), _ask("b"))
    assert _supports(source) == APART


def test_local_worked_out_from_too_many_names_is_not_read() -> None:
    names = [f"n{index}" for index in range(signer_support._MAX_DRAWN_NAMES)]
    fits = f"address who = lookup({' + '.join(names[:-1])});"
    assert _supports(_source(fits, _key("who"), ASK_LINE)) == APART
    too_many = f"address who = lookup({' + '.join(names)});"
    assert _supports(_source(too_many, _key("who"), ASK_LINE)) == EITHER


# --- Checkers that accept either kind -----------------------------------------------------------

CHECKER_IN_FILE = (
    "library SignatureChecker {\n"
    "    function isValidSignatureNow(address signer, bytes32 hash, bytes memory signature)"
    " internal view returns (bool) {\n"
    "        if (ecrecover(hash, 27, bytes32(0), bytes32(0)) == signer) return true;\n"
    "        return IERC1271(signer).isValidSignature(hash, signature) == 0x1626ba7e;\n"
    "    }\n"
    "}\n"
)


def _with_checker(*lines: str) -> list[str]:
    """The answers for the lines of the function, without those inside the library."""
    return _supports(_source(*lines) + CHECKER_IN_FILE)[: -2 or None]


def test_checker_called_for_another_signer_leaves_the_contract_check_alone() -> None:
    line = "require(SignatureChecker.isValidSignatureNow(a, h, sig));"
    assert _with_checker(line, ASK_LINE) == [KEY_OR_CONTRACT, CONTRACT_ONLY]
    assert _with_checker(line, KEY_LINE) == [KEY_OR_CONTRACT, KEY_ONLY]


def test_checker_called_for_the_same_signer_offers_it_both() -> None:
    line = "require(SignatureChecker.isValidSignatureNow(u.target, h, sig));"
    assert _with_checker(line, ASK_LINE) == EITHER
    line = "require(SignatureChecker.isValidSignatureNow(u.signer, h, sig));"
    assert _with_checker(line, KEY_LINE) == EITHER


def test_checker_attached_with_using_is_given_the_value_it_is_called_on() -> None:
    line = "require(SignatureChecker.isValidSignatureNow(a, h, sig));"
    attached = "require(u.target.isValidSignatureNow(h, sig));"
    assert signer_support._checker_signer(line, 0, len(line), {"SignatureChecker"}) == "a"
    assert signer_support._checker_signer(attached, 0, len(attached), set()) == "u.target"


@pytest.mark.parametrize(
    ("line", "owners", "expected"),
    [
        ("SignatureChecker.isValidSignatureNow(a, h, sig)", set(), "a"),
        ("SignatureCheckerLib.isValidSignatureNow( u . signer , h, sig)", set(), "u.signer"),
        ("Checks.isValidSignatureNow(a, h, sig)", {"Checks"}, "a"),
        ("isValidSignatureNow(a, h, sig)", set(), "a"),
        ("a.isValidSignatureNow(h, sig)", set(), "a"),
        ("Checks.isValidSignatureNow(h, sig)", set(), "Checks"),
        ("this.isValidSignatureNow(a, h, sig)", set(), None),
        ("super.isValidSignatureNow(a, h, sig)", set(), None),
        ("SignatureChecker.isValidSignatureNow(owners[0], h, sig)", set(), None),
        ("SignatureChecker.isValidSignatureNow(owner(), h, sig)", set(), None),
        ("SignatureChecker.isValidSignatureNow(a)", set(), None),
        ("SignatureChecker.isValidSignatureNow(a, h, sig", set(), None),
        ("isValidSignatureNow(a, h, sig) && isValidSignatureNow(b, h, sig)", set(), None),
        ("x" * 300 + ".isValidSignatureNow(h, sig)", set(), None),
        ("(" + "x" * 200 + ".isValidSignatureNow(h, sig)", set(), "x" * 200),
        ("wallets[0].isValidSignatureNow(h, sig)", set(), None),
        ("wallets[0] .first.isValidSignatureNow(h, sig)", set(), None),
        ("wallets[0]\n    .first.isValidSignatureNow(h, sig)", set(), None),
        ("wallet().isValidSignatureNow(h, sig)", set(), None),
        ("nothing here", set(), None),
    ],
)
def test_signer_of_a_checker_call(line: str, owners: set[str], expected: str | None) -> None:
    assert signer_support._checker_signer(line, 0, len(line), owners) == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("IERC1271(a).isValidSignature(h, sig)", "a"),
        ("a.staticcall(data)", "a"),
        ("SignatureChecker.isValidERC1271SignatureNow(a, h, sig)", "a"),
        ("a.isValidERC1271SignatureNow(h, sig)", "a"),
        (
            "SignatureChecker.isValidERC1271SignatureNow(a, h, sig) || b.isValidSignature(h, s)",
            None,
        ),
        ("SignatureChecker.isValidERC1271SignatureNow(a, h, sig) && b.call(data)", None),
        ("nothing here", None),
    ],
)
def test_contract_that_a_contract_check_asks(line: str, expected: str | None) -> None:
    assert signer_support._contract_signer(line, 0, len(line), set()) == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("IERC1271(signer).isValidSignature(h, sig)", "signer"),
        ("signer.isValidSignature(h, sig)", "signer"),
        ("order.maker.isValidSignature(h, sig)", "order.maker"),
        ("signer.staticcall(data)", "signer"),
        ("signer.call(data)", "signer"),
        ("signer.staticcall(abi.encodeCall(IERC1271.isValidSignature, (h, sig)))", "signer"),
        ("a.staticcall(x); b.staticcall(y)", None),
        ("IERC1271(a).isValidSignature(h, sig); b.staticcall(y)", "a"),
        ("IERC1271(a).isValidSignature(h, s) == IERC1271(b).isValidSignature(h, s)", None),
        ("IERC1271(a).isValidSignature(h, s) == wallets[0].isValidSignature(h, s)", None),
        ("a.staticcall(x) && wallets[0].staticcall(y)", None),
        ("foo(x).bar.isValidSignature(h, sig)", None),
        ("foo(x) .bar.isValidSignature(h, sig)", None),
        ("foo(x)\n    .bar.isValidSignature(h, sig)", None),
        ("orders[0] . maker.isValidSignature(h, sig)", None),
        ("IERC1271(orders[0] .maker).isValidSignature(h, sig)", None),
        ("IERC1271 ( order . maker ) . isValidSignature (h, sig)", "order.maker"),
        ("x" * 300 + ".isValidSignature(h, sig)", None),
        ("IERC1271(" + "x" * 300 + ").isValidSignature(h, sig)", None),
        ("(" + "x" * 200 + ".isValidSignature(h, sig)", "x" * 200),
        ("this.isValidSignature(h, sig)", None),
        ("super.isValidSignature(h, sig)", None),
        ("wallets[0].isValidSignature(h, sig)", None),
        ("wallet().isValidSignature(h, sig)", None),
        ("IERC1271(address(x)).isValidSignature(h, sig)", None),
        ("nothing here", None),
    ],
)
def test_contract_that_a_line_asks(line: str, expected: str | None) -> None:
    assert signer_support._asked(line, 0, len(line)) == expected


# --- Calls on the way ---------------------------------------------------------------------------


def test_pair_split_across_two_helpers_keeps_its_answer() -> None:
    source = (
        _source("_checkKey(h, v, r, s, u.signer);", "_checkContract(u.target, h, sig);")[:-2]
        + "    function _checkKey(bytes32 h, uint8 v, bytes32 r, bytes32 s, address who)"
        + " internal {\n"
        + "        require(ecrecover(h, v, r, s) == who);\n"
        + "    }\n"
        + "    function _checkContract(address who, bytes32 h, bytes calldata sig) internal {\n"
        + "        require(IERC1271(who).isValidSignature(h, sig) == MAGIC);\n"
        + "    }\n"
        + "}\n"
    )
    assert _supports(source) == EITHER


def test_helper_that_holds_one_check_beside_a_line_that_names_its_signer() -> None:
    source = (
        _source("_checkKey(h, v, r, s, u.signer);", ASK_LINE)[:-2]
        + "    function _checkKey(bytes32 h, uint8 v, bytes32 r, bytes32 s, address who)"
        + " internal {\n"
        + "        require(ecrecover(h, v, r, s) == who);\n"
        + "    }\n"
        + "}\n"
    )
    # The call to the helper names no signer, so neither line is set apart.
    assert _supports(source) == EITHER


VERIFY = (
    "    function _verify(Update calldata u, bytes32 h, bytes calldata sig, uint8 v, bytes32 r,"
    " bytes32 s) internal returns (bool) {\n"
    f"        {KEY_LINE}\n"
    f"        {ASK_LINE}\n"
    "        return true;\n"
    "    }\n"
)
ASKS = (
    "    function _asks(address who, bytes32 h, bytes calldata sig) internal returns (bool) {\n"
    "        return IERC1271(who).isValidSignature(h, sig) == MAGIC;\n"
    "    }\n"
)
RECOVER_LIBRARY = (
    "library ECDSA {\n"
    "    function recover(bytes32 h, bytes calldata sig) internal pure returns (address) {\n"
    "        return ecrecover(h, 27, bytes32(0), bytes32(0));\n"
    "    }\n"
    "}\n"
)


def _with(lines: list[str], *members: str) -> str:
    """The function of ``_source`` with further members of the contract after it."""
    return _source(*lines)[:-2] + "".join(members) + "}\n"


def test_pair_in_a_helper_that_the_entry_point_only_calls_is_split() -> None:
    source = _with(["_verify(u, h, sig, v, r, s);"], VERIFY)
    assert _supports(source) == APART
    assert _notes(source)[0] == (
        "Recovers the signer of a secp256k1 signature. Function _verify has this check for "
        "u.signer and an ERC-1271 check for u.target, so the two are about different signers: "
        "a contract account cannot be the signer this line recovers."
    )


def test_pair_in_a_helper_beside_a_check_in_its_caller() -> None:
    # The caller asks the contract of a. Whether a is the signer the helper
    # recovers cannot be read across the call, so the recovery keeps its
    # answer. The helper's own contract check has only other signers' keys
    # beside it, here and in the caller.
    source = _with(["_verify(u, h, sig, v, r, s);", _ask("a")], VERIFY)
    assert _supports(source) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT, CONTRACT_ONLY]


def test_line_that_recovers_a_key_and_calls_a_helper_that_asks_a_contract() -> None:
    line = "require(ecrecover(h, v, r, s) == u.signer || _asks(a, h, sig));"
    source = _with([line, ASK_LINE], ASKS)
    # The first line reaches both kinds itself. The second names another signer than the first.
    assert _supports(source) == [KEY_OR_CONTRACT, CONTRACT_ONLY, KEY_OR_CONTRACT]


def test_line_that_asks_a_contract_and_calls_a_helper_with_a_pair() -> None:
    line = "require(IERC1271(b).isValidSignature(h, sig) == MAGIC && _verify(u, h, sig, v, r, s));"
    source = _with([line], VERIFY)
    # The helper's recovery is reached only beside the caller's check of b,
    # which may be the same signer under another name.
    assert _supports(source) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT, CONTRACT_ONLY]


def test_two_helpers_called_on_one_line_are_not_told_apart() -> None:
    source = _with(["_verify(u, h, sig, v, r, s); _asks(a, h, sig);"], VERIFY, ASKS)
    assert _supports(source) == [KEY_OR_CONTRACT, CONTRACT_ONLY, KEY_OR_CONTRACT]


def test_library_called_on_a_line_that_also_reaches_the_other_kind_is_not_set_apart() -> None:
    line = "require(ECDSA.recover(h, sig) == a && _asks(b, h, sig));"
    source = _with([line, ASK_LINE], ASKS) + RECOVER_LIBRARY
    # The last answer is the recovery inside the library. The line that calls
    # it also asks a contract through the helper.
    assert _supports(source) == [
        KEY_OR_CONTRACT,
        CONTRACT_ONLY,
        KEY_OR_CONTRACT,
        KEY_OR_CONTRACT,
    ]


def test_recovery_two_calls_below_the_line_that_names_its_signer_stands_alone() -> None:
    source = (
        _source("if (ECDSA.recover(h, sig) != u.signer) revert();", ASK_LINE)
        + "library ECDSA {\n"
        + "    function recover(bytes32 h, bytes calldata sig) internal pure returns (address) {\n"
        + "        return Low.raw(h);\n"
        + "    }\n"
        + "}\n"
        + "library Low {\n"
        + "    function raw(bytes32 h) internal pure returns (address) {\n"
        + "        return ecrecover(h, 27, bytes32(0), bytes32(0));\n"
        + "    }\n"
        + "}\n"
    )
    assert _supports(source) == [KEY_ONLY, CONTRACT_ONLY, KEY_ONLY]
    assert _notes(source)[2] == (
        "Recovers the signer of a secp256k1 signature. Function apply reaches this line for "
        "u.signer and an ERC-1271 check for u.target, so the two are about different signers: "
        "a contract account cannot be the signer this line recovers."
    )


def test_note_names_the_first_function_on_the_way_that_keeps_two_signers_apart() -> None:
    source = (
        _source("if (ECDSA.recover(h, sig) != u.signer) revert();", ASK_LINE)
        + "library ECDSA {\n"
        + "    function recover(bytes32 h, bytes calldata sig) internal view returns (address) {\n"
        + "        return Deep.check(h, sig);\n"
        + "    }\n"
        + "}\n"
        + "library Deep {\n"
        + "    struct Pair { address k; address c; }\n"
        + "    function check(bytes32 h, bytes calldata sig) internal view returns (address) {\n"
        + "        Pair memory p = pair();\n"
        + "        require(ecrecover(h, 27, bytes32(0), bytes32(0)) == p.k);\n"
        + "        require(IERC1271(p.c).isValidSignature(h, sig) == MAGIC);\n"
        + "        return p.k;\n"
        + "    }\n"
        + "}\n"
    )
    # The first line reaches the contract check in Deep, so it keeps its answer.
    # The recovery in Deep is reached for u.signer, and the contract checks on
    # the way are for u.target and p.c.
    assert _supports(source) == [KEY_OR_CONTRACT, CONTRACT_ONLY, KEY_ONLY, KEY_OR_CONTRACT]
    assert _notes(source)[2] == (
        "Recovers the signer of a secp256k1 signature. Function apply reaches this line for "
        "u.signer and an ERC-1271 check for u.target, so the two are about different signers: "
        "a contract account cannot be the signer this line recovers."
    )


def test_entry_point_with_no_other_check_is_still_the_one_the_note_names() -> None:
    source = (
        _with(
            ["if (ECDSA.recover(h, sig) != u.signer) revert();", ASK_LINE],
            "    function plain(bytes32 h, bytes calldata sig) external {\n"
            "        ECDSA.recover(h, sig);\n"
            "    }\n",
        )
        + RECOVER_LIBRARY
    )
    assert _supports(source) == [KEY_ONLY, CONTRACT_ONLY, KEY_ONLY, KEY_ONLY]
    assert _notes(source)[3] == (
        "Recovers the signer of a secp256k1 signature. Function plain reaches this line and "
        "no ERC-1271 check: a contract account cannot be the signer this line recovers."
    )


def test_function_on_the_way_with_too_many_checks_is_not_passed_through() -> None:
    limit = signer_support._MAX_SPLIT_LINES
    asks = "".join(
        f"        require(IERC1271(q{index}).isValidSignature(h, sig) == MAGIC);\n"
        for index in range(limit + 1)
    )
    source = (
        _source("if (ECDSA.recover(h, sig) != u.signer) revert();", ASK_LINE)
        + "library ECDSA {\n"
        + "    function recover(bytes32 h, bytes calldata sig) internal view returns (address) {\n"
        + "        require(ecrecover(h, 27, bytes32(0), bytes32(0)) == p);\n"
        + asks
        + "    }\n"
        + "}\n"
    )
    # The library function is reached for u.signer, and has more contract
    # checks beside its recovery than are compared.
    assert _supports(source) == [
        KEY_OR_CONTRACT,
        CONTRACT_ONLY,
        KEY_OR_CONTRACT,
        *[KEY_OR_CONTRACT] * (limit + 1),
    ]


def test_check_in_a_modifier_keeps_its_answer() -> None:
    source = (
        "contract Registry {\n"
        "    modifier signed(bytes32 h, uint8 v, bytes32 r, bytes32 s, address who) {\n"
        "        require(ecrecover(h, v, r, s) == who);\n"
        "        _;\n"
        "    }\n"
        "    function apply(address a, address b, bytes32 h, bytes calldata sig, uint8 v,"
        " bytes32 r, bytes32 s) external signed(h, v, r, s, a) {\n"
        "        require(IERC1271(b).isValidSignature(h, sig) == MAGIC);\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == EITHER


def test_library_reached_only_from_the_line_that_names_another_signer_stands_alone() -> None:
    assert _set_answers(UPDATE_SET, "Updates")[:2] == [
        ("lib/ECDSA.sol", 4, KEY_ONLY),
        ("lib/SignatureCheckerLib.sol", 3, CONTRACT_ONLY),
    ]


def test_library_reached_also_for_the_same_signer_through_another_entry_point_stands_alone() -> (
    None
):
    # One entry point that keeps the two apart is enough, as one that reaches
    # no check of the other kind always was.
    both = (
        "contract Updates2 is Updates {\n"
        "    function either(address who, bytes32 digest, bytes calldata signature) external {\n"
        "        if (ECDSA.recoverCalldata(digest, signature) != who) {\n"
        "            require(SignatureCheckerLib.isValidERC1271SignatureNowCalldata("
        "who, digest, signature));\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    sources = {**UPDATE_SET, "src/Updates2.sol": both}
    answers = dict(
        ((source, line), support) for source, line, support in _set_answers(sources, "Updates2")
    )
    assert answers[("lib/ECDSA.sol", 4)] == KEY_ONLY
    assert answers[("lib/SignatureCheckerLib.sol", 3)] == CONTRACT_ONLY
    assert answers[("src/Updates2.sol", 3)] == KEY_OR_CONTRACT
    assert answers[("src/Updates2.sol", 4)] == KEY_OR_CONTRACT


def test_library_reached_only_for_one_signer_both_ways_accepts_either() -> None:
    both = (
        "contract Either {\n"
        "    function either(address who, bytes32 digest, bytes calldata signature) external {\n"
        "        if (ECDSA.recoverCalldata(digest, signature) != who) {\n"
        "            require(SignatureCheckerLib.isValidERC1271SignatureNowCalldata("
        "who, digest, signature));\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    sources = {
        "src/Either.sol": both,
        "lib/ECDSA.sol": ECDSA_LIBRARY,
        "lib/SignatureCheckerLib.sol": CHECKER_LIBRARY,
    }
    assert {support for _, _, support in _set_answers(sources, "Either")} == {KEY_OR_CONTRACT}


def test_function_deeper_down_that_mixes_the_two_is_not_set_apart() -> None:
    # The account asks its plugin or checks its owner. Inside the checker the
    # owner may pass either way, so those lines keep their answer.
    sources = {"src/Account.sol": ACCOUNT, "lib/SignatureChecker.sol": OPEN_CHECKER}
    answers = _set_answers(sources, "Account")
    assert answers[:2] == [
        ("lib/SignatureChecker.sol", 3, KEY_OR_CONTRACT),
        ("lib/SignatureChecker.sol", 5, KEY_OR_CONTRACT),
    ]


def test_function_the_deployed_contract_does_not_reach_is_still_not_reached() -> None:
    sources = {**UPDATE_SET, "src/Other.sol": "contract Other { function f() external {} }\n"}
    assert {support for _, _, support in _set_answers(sources, "Other")} == {NOT_REACHED}


def test_answers_do_not_depend_on_the_order_the_sources_arrive_in() -> None:
    forward = _set_answers(UPDATE_SET, "Updates")
    backward = _set_answers(dict(reversed(list(UPDATE_SET.items()))), "Updates")
    assert sorted(forward) == sorted(backward)
    assert _set_notes(UPDATE_SET, "Updates") == _set_notes(
        dict(reversed(list(UPDATE_SET.items()))), "Updates"
    )


# --- Notes ---------------------------------------------------------------------------------------


def test_long_signer_names_are_cut_in_the_note() -> None:
    long_key = "k" * (MAX_NOTE_NAME_CHARS + 40)
    long_ask = "c" * (MAX_NOTE_NAME_CHARS + 40)
    source = _source(
        f"address {long_key} = lookup(a);",
        f"address {long_ask} = lookup(b);",
        _key(long_key),
        _ask(long_ask),
    )
    assert _supports(source) == APART
    for note in _notes(source):
        assert "k" * MAX_NOTE_NAME_CHARS + "..." in note
        assert "c" * MAX_NOTE_NAME_CHARS + "..." in note
        assert "k" * (MAX_NOTE_NAME_CHARS + 1) not in note
        assert len(note) <= MAX_SIGNER_NOTE_CHARS


def test_longest_note_fits_the_schema() -> None:
    name = "n" * 200
    source = (
        "contract Registry {\n"
        f"    function {name}(address {name}a, address {name}b, bytes32 h, bytes calldata sig,"
        " uint8 v, bytes32 r, bytes32 s) external {\n"
        f"        {_key(name + 'a')}\n"
        f"        {_ask(name + 'b')}\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == APART
    assert max(len(note) for note in _notes(source)) <= MAX_SIGNER_NOTE_CHARS


# --- Limits --------------------------------------------------------------------------------------


def test_function_with_many_checks_of_one_kind_is_not_split() -> None:
    limit = signer_support._MAX_SPLIT_LINES
    asks = [_ask(f"u.t{index}") for index in range(limit)]
    assert _supports(_source(KEY_LINE, *asks)) == [KEY_ONLY, *[CONTRACT_ONLY] * limit]
    asks.append(_ask(f"u.t{limit}"))
    supports = _supports(_source(KEY_LINE, *asks))
    # The key line still has too many contract checks beside it. Each contract
    # check has one key recovery beside it, which names another signer.
    assert supports == [KEY_OR_CONTRACT, *[CONTRACT_ONLY] * (limit + 1)]


def test_nothing_is_split_once_the_scanning_budget_is_used_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(signer_support, "_SPLIT_SCAN_FIXED", 0)
    monkeypatch.setattr(signer_support, "_SPLIT_SCAN_FACTOR", 0)
    assert _supports(_source(KEY_LINE, ASK_LINE)) == EITHER
    assert _supports(UPDATES) == EITHER
    assert {support for _, _, support in _set_answers(UPDATE_SET, "Updates")} == {KEY_OR_CONTRACT}


def test_functions_past_the_number_of_lines_kept_are_not_split(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(signer_support, "_MAX_SITE_LINES", 2)
    assert _supports(_source(KEY_LINE, ASK_LINE)) == APART
    monkeypatch.setattr(signer_support, "_MAX_SITE_LINES", 1)
    assert _supports(_source(KEY_LINE, ASK_LINE)) == EITHER


def test_only_lines_that_lead_to_a_check_are_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(signer_support, "_MAX_SITE_LINES", 2)
    filler = [f"emitted({index});" for index in range(50)]
    source = _with([*filler, KEY_LINE, ASK_LINE], "    function emitted(uint256 n) internal {}\n")
    assert _supports(source) == APART


def _least_budget(source: str, monkeypatch: pytest.MonkeyPatch) -> int:
    """The smallest fixed budget with which the first two checks of ``source`` are split."""
    monkeypatch.setattr(signer_support, "_SPLIT_SCAN_FACTOR", 0)
    low, high = 0, 64 * len(source)
    while low < high:
        middle = (low + high) // 2
        monkeypatch.setattr(signer_support, "_SPLIT_SCAN_FIXED", middle)
        if _supports(source)[:2] == APART:
            high = middle
        else:
            low = middle + 1
    monkeypatch.setattr(signer_support, "_SPLIT_SCAN_FIXED", low)
    assert _supports(source)[:2] == APART
    return low


def _body_chars(source: str) -> int:
    """The length of the body of the function ``_source`` writes."""
    return len(source) - len(HEAD) - len("}\n")


def test_reading_a_line_is_charged_to_the_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source(KEY_LINE, ASK_LINE)
    # Turning to the source costs its length, and each of the two lines a look back.
    least = _least_budget(source, monkeypatch)
    assert least >= len(source) + 2 * signer_support._LOOK_COST


def test_looking_for_the_writes_to_a_name_is_charged_to_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filler = [f"emit Step({index});" for index in range(500)]
    source = _source(*filler, KEY_LINE, ASK_LINE)
    # The function is read once for its lines and three times for the writes to u.
    assert _least_budget(source, monkeypatch) >= len(source) + 3.5 * _body_chars(source)


def test_following_a_recovered_address_is_charged_to_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filler = [f"emit Step({index});" for index in range(500)]
    lines = [*filler, "address got = ecrecover(h, v, r, s);", "require(got == u.signer);"]
    source = _source(*lines, ASK_LINE)
    # Once more than the last test: the function is read for the uses of got.
    assert _least_budget(source, monkeypatch) >= len(source) + 4.5 * _body_chars(source)


def test_each_use_of_a_recovered_address_is_charged_to_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uses = 200
    lines = ["address got = ecrecover(h, v, r, s);", *["require(got == u.signer);"] * uses]
    source = _source(*lines, ASK_LINE)
    least = _least_budget(source, monkeypatch)
    assert least >= len(source) + uses * signer_support._LOOK_COST


def test_budget_grows_with_the_source() -> None:
    assert signer_support._SPLIT_SCAN_FACTOR > 0
    assert signer_support._SPLIT_SCAN_FIXED > 0


def _many_functions(count: int) -> str:
    body = f"        {KEY_LINE}\n        {ASK_LINE}\n"
    functions = "".join(
        f"    function f{index}(Update calldata u, bytes32 h, bytes calldata sig, uint8 v,"
        f" bytes32 r, bytes32 s) external {{\n{body}    }}\n"
        for index in range(count)
    )
    return "contract Registry {\n" + functions + "}\n"


def _hostile_sources() -> dict[str, str]:
    name = "x" * 200
    copies = [f"address c0 = {name};"] + [
        f"address c{index} = c{index - 1};" for index in range(1, 2_000)
    ]
    return {
        "many pairs in one function": _source(
            *[line for index in range(3_000) for line in (_key(f"u.k{index}"), _ask(f"u.c{index}"))]
        ),
        "many functions with a pair each": _many_functions(2_000),
        "a long chain of copies": _source(*copies, _key("c1999"), ASK_LINE),
        "one name written many times": _source(
            *[f"a = b; // {index}" for index in range(5_000)], _key("a"), _ask("b")
        ),
        "a local worked out from many names": _source(
            "address who = lookup(" + " + ".join(f"n{index}" for index in range(20_000)) + ");",
            _key("who"),
            ASK_LINE,
        ),
        "many tuples": _source(
            *[f"(uint256 p{index}, uint256 q{index}) = pair();" for index in range(4_000)],
            KEY_LINE,
            ASK_LINE,
        ),
        "a recovery that never closes": _source(
            "require(ecrecover(h, v, r, s" + " == u.signer" * 5_000, ASK_LINE
        ),
        "many recoveries on one line": _source(
            "require(" + " && ".join(["ecrecover(h, v, r, s) == u.signer"] * 3_000) + ");",
            ASK_LINE,
        ),
        "long dotted names": _source(
            _key(".".join(["u"] + ["f"] * 20_000)), _ask(".".join(["u"] + ["g"] * 20_000))
        ),
        "long names with spaces round the dots": _source(
            _key(" . ".join(["u"] + ["f"] * 20_000)), _ask(" . ".join(["u"] + ["g"] * 20_000))
        ),
        "long names before each check": _source(
            *[
                line
                for index in range(1_500)
                for line in (
                    f"require({' . '.join(['a'] * 60)} . k{index} == ecrecover(h, v, r, s));",
                    f"require({' . '.join(['a'] * 60)} . c{index} . isValidSignature(h, sig));",
                )
            ]
        ),
        "a recovered address named many times": _source(
            "address got = ecrecover(h, v, r, s);",
            *[f"require({' . '.join(['a'] * 60)} == got);" for _ in range(3_000)],
            ASK_LINE,
        ),
        # Each name of a signer is looked for through the whole function.
        "a large function with many names and many tuples": _source(
            *[f"(uint p{index},uint q{index})=f();" for index in range(36_000)],
            *[_key(f"k{index}") for index in range(60)],
            *[_ask(f"c{index}") for index in range(60)],
        ),
        "a large function with many recovered addresses": _source(
            *[f"n{index}=m{index};" for index in range(60_000)],
            *[
                line
                for index in range(60)
                for line in (
                    f"address g{index} = ecrecover(h, v, r, s);",
                    f"require(g{index} == k{index});",
                )
            ],
            *[_ask(f"c{index}") for index in range(60)],
        ),
        "many declarations after long words": _source(
            *[f"{'T' * 250} w{index} = a;" for index in range(3_000)], _key("w0"), ASK_LINE
        ),
    }


@pytest.mark.parametrize("name", sorted(_hostile_sources()))
def test_source_written_to_be_slow_is_answered_within_the_time_budget(name: str) -> None:
    source = _hostile_sources()[name]
    started = time.perf_counter()
    findings = scan_solidity_source(source)
    elapsed = time.perf_counter() - started
    assert findings
    assert elapsed < TIME_BUDGET_SECONDS, f"{name} took {elapsed:.2f}s"


def _wide_set(files: int, functions: int) -> dict[str, str]:
    sources = {
        f"src/F{index}.sol": _many_functions(functions).replace("Registry", f"Registry{index}")
        for index in range(files)
    }
    sources["src/Top.sol"] = (
        "contract Top is " + ", ".join(f"Registry{index}" for index in range(files)) + " {}\n"
    )
    return sources


def test_every_pair_of_a_set_is_split() -> None:
    answers = _set_answers(_wide_set(10, 20), "Top")
    assert len(answers) == 10 * 20 * 2
    assert {support for _, _, support in answers} == {KEY_ONLY, CONTRACT_ONLY}


def test_set_written_to_be_slow_is_answered_within_the_time_budget() -> None:
    sources = _wide_set(50, 40)
    started = time.perf_counter()
    answers = _set_answers(sources, "Top")
    elapsed = time.perf_counter() - started
    assert len(answers) == 50 * 40 * 2
    # Past the scanning budget a pair keeps the answer it had before.
    assert {support for _, _, support in answers} <= {KEY_ONLY, CONTRACT_ONLY, KEY_OR_CONTRACT}
    assert elapsed < TIME_BUDGET_SECONDS, f"took {elapsed:.2f}s"


@pytest.mark.parametrize(
    "lines",
    [
        [f"require({'x' * 300} == ecrecover(h, v, r, s));", ASK_LINE],
        [KEY_LINE, f"require(IERC1271({'x' * 300}).isValidSignature(h, sig) == MAGIC);"],
        [KEY_LINE, f"require({'x' * 300}.isValidSignature(h, sig) == MAGIC);"],
    ],
)
def test_name_too_long_to_read_backwards_is_not_read(lines: list[str]) -> None:
    assert _supports(_source(*lines)) == EITHER


def test_name_before_the_recovery_is_read_at_the_start_of_the_body() -> None:
    # Nothing stands before the name here but the brace of the function.
    source = (
        "contract Registry {\n"
        "    function apply(address a, address b, bytes32 h, bytes calldata sig, uint8 v,"
        " bytes32 r, bytes32 s) external {a == ecrecover(h, v, r, s);\n"
        "        require(IERC1271(b).isValidSignature(h, sig) == MAGIC);\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == APART


def test_name_in_a_note_is_written_without_the_space_round_its_dots() -> None:
    source = _source(_key("u\t.  signer"), _ask("u .\ttarget"))
    assert _supports(source) == APART
    for note in _notes(source):
        assert "u.signer" in note
        assert "u.target" in note
        assert "\t" not in note


def test_name_in_a_note_holds_only_the_characters_of_a_name() -> None:
    # A name is read by a pattern of letters, digits, _ and $, joined by dots,
    # so nothing else from the source can reach a note through it.
    for source in (UPDATES, ACCOUNT + OPEN_CHECKER, _source(_key("$a_1.b$"), _ask("_c.$d9"))):
        for note in _notes(source):
            if " for " not in note:
                continue
            quoted = note.split(" for ")[1:]
            names = [part.split(" ")[0].rstrip(",") for part in quoted]
            assert names
            for name in names:
                assert re.fullmatch(r"[A-Za-z0-9_$.]+", name), name


def _chain_across_sources(units: int, length: int) -> dict[str, str]:
    """A call chain that goes through the libraries of ``units`` sources in turn."""
    members: dict[int, list[str]] = {unit: [] for unit in range(units)}
    for index in range(length):
        body = (
            f"L{(index + 1) % units}.f{index + 1}(x, y, h, sig);"
            if index + 1 < length
            else f"{_key('x')}\n        {_ask('y')}"
        )
        members[index % units].append(
            f"    function f{index}(address x, address y, bytes32 h, bytes calldata sig)"
            f" internal {{\n        {body}\n    }}\n"
        )
    sources = {
        f"src/L{unit}.sol": f"library L{unit} {{\n" + "".join(members[unit]) + "}\n"
        for unit in range(units)
    }
    sources["src/Top.sol"] = (
        "contract Top {\n"
        "    function go(address x, address y, bytes32 h, bytes calldata sig) external {\n"
        "        L0.f0(x, y, h, sig);\n"
        "    }\n"
        "}\n"
    )
    return sources


def test_pair_at_the_end_of_a_chain_across_sources_is_split() -> None:
    answers = _set_answers(_chain_across_sources(units=6, length=30), "Top")
    assert [support for _, _, support in answers] == APART


def test_work_on_a_chain_across_sources_is_bounded_by_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A bracket map is kept for a few sources only, so each step of this chain
    # would build one again. The budget charges a source's length for that.
    length = 120
    sources = _chain_across_sources(units=6, length=length)
    built: list[int] = []
    build = brackets.BracketMap.__init__

    def counting(self: brackets.BracketMap, text: str) -> None:
        built.append(len(text))
        build(self, text)

    monkeypatch.setattr(brackets.BracketMap, "__init__", counting)
    monkeypatch.setattr(signer_support, "_SPLIT_SCAN_FACTOR", 0)
    monkeypatch.setattr(
        signer_support, "_SPLIT_SCAN_FIXED", 3 * max(len(text) for text in sources.values())
    )
    answers = _set_answers(sources, "Top")
    assert [support for _, _, support in answers] == EITHER
    assert len(built) < length // 4
