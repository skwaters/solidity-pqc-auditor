"""Which check a line that accepts a key or a contract tries first (issue #185).

A line answered ``KEY_OR_CONTRACT`` either recovers a key and falls back to
ERC-1271, or tests the signer's code and asks a contract without trying the key.
The scanner reads which in the function where the two checks come together.

The libraries below are reduced copies of the shapes found in verified sources:
OpenZeppelin's ``SignatureChecker`` before and after 5.1, Solady's
``SignatureCheckerLib``, Seaport's verifier and the checker of USDC. No test
makes a network call.
"""

from __future__ import annotations

import ast
import json
import time
from collections.abc import Collection, Iterable
from pathlib import Path

import pytest
from evals.survey_check import RESULTS_PATH as SURVEY_RESULTS_PATH
from pydantic import ValidationError

from deployed.selection import SelectionEntry
from deployed.sourcify import Reply, contract_url
from deployed.survey import Status, Survey, SurveySink, survey_address
from scanner import check_order, signer_support
from scanner.check_order import (
    CODE_FIRST,
    KEY_FIRST,
    MAX_FOLLOWED_FUNCTIONS,
    MAX_TEST_HELPER_CHARS,
    NOT_READ,
    ORDER_VALUES,
    CheckOrders,
    Placed,
    Reading,
)
from scanner.lexer import prepare_source_for_scan
from scanner.signer_support import (
    CALLERS_UNKNOWN,
    CONTRACT_ONLY,
    KEY_ONLY,
    KEY_OR_CONTRACT,
    NOT_REACHED,
    SignerAnswer,
)
from scanner.sink_scanner import scan_solidity_source
from scanner.source_set import scan_deployed_source_set
from scanner.web import scan_to_json
from schemas.audit_schema import (
    MAX_SIGNER_NOTE_CHARS,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerOrder,
    SignerSupport,
    UsageCategory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TIME_BUDGET_SECONDS = 5.0
HOSTILE_CHARS = 200_000

KEY_FIRST_TEXT = (
    "tries the key first: the key recovery comes before the ERC-1271 check, and no test of an "
    "account's code comes before it."
)
CODE_FIRST_TEXT = "tests an account's code before the key recovery and the ERC-1271 check."

# --- Reduced copies of the libraries -------------------------------------------------------------

ECDSA = """library ECDSA {
    enum RecoverError { NoError, InvalidSignature }

    function tryRecover(bytes32 hash, bytes memory signature)
        internal
        pure
        returns (address, RecoverError)
    {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }
        return (ecrecover(hash, v, r, s), RecoverError.NoError);
    }
}
"""

_ASK_NOW = """
    function isValidERC1271SignatureNow(address signer, bytes32 hash, bytes memory signature)
        internal
        view
        returns (bool)
    {
        (bool success, bytes memory result) = signer.staticcall(
            abi.encodeCall(IERC1271.isValidSignature, (hash, signature))
        );
        return (success && result.length >= 32);
    }
"""

# OpenZeppelin 4.x: the key is tried, and the contract is asked when it does not match.
CHECKER_KEY_FIRST = (
    """library SignatureChecker {
    function isValidSignatureNow(address signer, bytes32 hash, bytes memory signature)
        internal
        view
        returns (bool)
    {
        (address recovered, ECDSA.RecoverError error) = ECDSA.tryRecover(hash, signature);
        return
            (error == ECDSA.RecoverError.NoError && recovered == signer) ||
            isValidERC1271SignatureNow(signer, hash, signature);
    }
"""
    + _ASK_NOW
    + "}\n"
)

# OpenZeppelin 5.1 and later: an address with code is asked, and its key is not tried.
CHECKER_CODE_FIRST = (
    """library SignatureChecker {
    function isValidSignatureNow(address signer, bytes32 hash, bytes memory signature)
        internal
        view
        returns (bool)
    {
        if (signer.code.length == 0) {
            (address recovered, ECDSA.RecoverError err) = ECDSA.tryRecover(hash, signature);
            return err == ECDSA.RecoverError.NoError && recovered == signer;
        } else {
            return isValidERC1271SignatureNow(signer, hash, signature);
        }
    }
"""
    + _ASK_NOW
    + """
    function isValidSignatureNow(bytes memory signer, bytes32 hash, bytes memory signature)
        internal
        view
        returns (bool)
    {
        if (signer.length < 20) {
            return false;
        } else if (signer.length == 20) {
            return isValidSignatureNow(address(bytes20(signer)), hash, signature);
        } else {
            return false;
        }
    }
}
"""
)

ORDERS = """contract Orders {
    function fill(address maker, bytes32 hash, bytes calldata signature) external view {
        require(SignatureChecker.isValidSignatureNow(maker, hash, signature), "bad signature");
    }
}
"""

# Solady: one function, in assembly, that looks at the signer's code first.
SOLADY = """library SignatureCheckerLib {
    function isValidSignatureNow(address signer, bytes32 hash, bytes memory signature)
        internal
        view
        returns (bool isValid)
    {
        if (signer == address(0)) return isValid;
        assembly {
            let m := mload(0x40)
            for {} 1 {} {
                if iszero(extcodesize(signer)) {
                    mstore(0x00, hash)
                    mstore(0x40, mload(add(signature, 0x20)))
                    let recovered := mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20))
                    isValid := gt(returndatasize(), shl(96, xor(signer, recovered)))
                    mstore(0x40, m)
                    break
                }
                let f := shl(224, 0x1626ba7e)
                mstore(m, f)
                mstore(add(m, 0x04), hash)
                let d := add(m, 0x24)
                isValid := staticcall(gas(), signer, m, add(returndatasize(), 0x44), d, 0x20)
                isValid := and(eq(mload(d), f), isValid)
                break
            }
        }
    }
}
"""

DEPOSITORY = """contract Depository {
    function execute(address allocator, bytes32 digest, bytes memory signature) external view {
        require(SignatureCheckerLib.isValidSignatureNow(allocator, digest, signature));
    }
}
"""

# Seaport: the key is tried in assembly, the contract is asked when it does not
# match, and the signer's code is looked at only to choose the error.
SEAPORT = """contract Verifier {
    function assertValid(address signer, bytes32 digest, bytes memory signature) external view {
        bool success;
        assembly {
            let recovered := mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20))
            success := eq(signer, recovered)
            if iszero(success) {
                mstore(0x00, 0x1626ba7e00000000000000000000000000000000000000000000000000000000)
                success := staticcall(gas(), signer, 0x00, 0x64, 0x00, 0x20)
                if iszero(success) {
                    if extcodesize(signer) {
                        revert(0, 0)
                    }
                }
            }
        }
        require(success);
    }
}
"""

# USDC: the helper that tests the code and the call that recovers have no label of their own.
USDC_RECOVER = """library ECRecover {
    function recover(bytes32 digest, bytes memory signature) internal pure returns (address) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        return ecrecover(digest, v, r, s);
    }
}
"""
USDC_CHECKER = """library SignatureChecker {
    function isValidSignatureNow(address signer, bytes32 digest, bytes memory signature)
        external
        view
        returns (bool)
    {
        if (!isContract(signer)) {
            return ECRecover.recover(digest, signature) == signer;
        }
        return isValidERC1271SignatureNow(signer, digest, signature);
    }

    function isValidERC1271SignatureNow(address signer, bytes32 digest, bytes memory signature)
        internal
        view
        returns (bool)
    {
        (bool success, bytes memory result) = signer.staticcall(
            abi.encodeWithSelector(IERC1271.isValidSignature.selector, digest, signature)
        );
        return (success && result.length >= 32);
    }

    function isContract(address addr) internal view returns (bool) {
        uint256 size;
        assembly {
            size := extcodesize(addr)
        }
        return size > 0;
    }
}
"""
USDC_TOKEN = """contract Token {
    function permit(address owner, bytes32 digest, bytes memory signature) external view {
        require(SignatureChecker.isValidSignatureNow(owner, digest, signature), "invalid");
    }
}
"""


def _file(*parts: str) -> str:
    return "\n".join(parts)


def _found(source: str) -> list[tuple[int, str, str, str]]:
    """``(line, pattern, answer, order)`` of each finding of one source."""
    return [
        (
            int(item["line_number"]),
            str(item["matched_pattern"]),
            str(item["signer_support"]),
            str(item["signer_order"]),
        )
        for item in scan_solidity_source(source)
    ]


def _orders(source: str) -> list[str]:
    return [str(item["signer_order"]) for item in scan_solidity_source(source)]


def _in_set(sources: dict[str, str], contract: str) -> dict[tuple[str, str], set[tuple[str, str]]]:
    """``(source, pattern)`` -> the ``(answer, order)`` pairs of its findings."""
    scan = scan_deployed_source_set(sources, contract)
    assert scan.contract_found is True
    found: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for item in scan.findings:
        found.setdefault((str(item["file_path"]), str(item["matched_pattern"])), set()).add(
            (str(item["signer_support"]), str(item["signer_order"]))
        )
    return found


def _line_of(source: str, text: str) -> int:
    (line,) = [number for number, line in enumerate(source.splitlines(), start=1) if text in line]
    return line


# --- The five shapes -----------------------------------------------------------------------------


def test_the_checker_that_tries_the_key_first_is_read_so() -> None:
    sources = {"ECDSA.sol": ECDSA, "SignatureChecker.sol": CHECKER_KEY_FIRST, "Orders.sol": ORDERS}
    assert _in_set(sources, "Orders") == {
        # The recovery itself is in a function that holds one kind of check.
        ("ECDSA.sol", "ecrecover"): {(KEY_OR_CONTRACT, NOT_READ)},
        ("SignatureChecker.sol", "ECDSA."): {(KEY_OR_CONTRACT, KEY_FIRST)},
        ("SignatureChecker.sol", "isValidSignature"): {(KEY_OR_CONTRACT, NOT_READ)},
        ("Orders.sol", "SignatureChecker."): {(KEY_OR_CONTRACT, KEY_FIRST)},
    }


def test_the_checker_that_tests_the_code_first_is_read_so() -> None:
    sources = {"ECDSA.sol": ECDSA, "SignatureChecker.sol": CHECKER_CODE_FIRST, "Orders.sol": ORDERS}
    assert _in_set(sources, "Orders") == {
        ("ECDSA.sol", "ecrecover"): {(KEY_OR_CONTRACT, NOT_READ)},
        ("SignatureChecker.sol", "ECDSA."): {(KEY_OR_CONTRACT, CODE_FIRST)},
        ("SignatureChecker.sol", "isValidSignature"): {(KEY_OR_CONTRACT, NOT_READ)},
        ("Orders.sol", "SignatureChecker."): {(KEY_OR_CONTRACT, CODE_FIRST)},
    }


def test_the_assembly_checker_that_tests_the_code_first_is_read_so() -> None:
    assert _in_set({"Lib.sol": SOLADY, "Depository.sol": DEPOSITORY}, "Depository") == {
        ("Lib.sol", "0x01"): {(KEY_OR_CONTRACT, CODE_FIRST)},
        ("Lib.sol", "isValidSignature"): {(KEY_OR_CONTRACT, CODE_FIRST)},
        ("Depository.sol", "SignatureCheckerLib."): {(KEY_OR_CONTRACT, CODE_FIRST)},
    }


def test_a_code_test_after_both_checks_does_not_make_the_code_first() -> None:
    """Seaport looks at the signer's code only to choose which error to raise."""
    assert _found(SEAPORT) == [
        (_line_of(SEAPORT, "staticcall(gas(), 1,"), "0x01", KEY_OR_CONTRACT, KEY_FIRST),
        (
            _line_of(SEAPORT, "staticcall(gas(), signer"),
            "isValidSignature",
            KEY_OR_CONTRACT,
            KEY_FIRST,
        ),
    ]


def test_a_code_test_in_a_helper_and_a_recovery_without_a_label_are_read() -> None:
    sources = {"ECRecover.sol": USDC_RECOVER, "Checker.sol": USDC_CHECKER, "Token.sol": USDC_TOKEN}
    assert _in_set(sources, "Token") == {
        ("ECRecover.sol", "ecrecover"): {(KEY_OR_CONTRACT, NOT_READ)},
        ("Checker.sol", "isValidSignature"): {(KEY_OR_CONTRACT, NOT_READ)},
        ("Token.sol", "SignatureChecker."): {(KEY_OR_CONTRACT, CODE_FIRST)},
    }


# --- The note ------------------------------------------------------------------------------------


def test_the_note_names_the_function_where_the_two_checks_come_together() -> None:
    sources = {"ECDSA.sol": ECDSA, "SignatureChecker.sol": CHECKER_KEY_FIRST, "Orders.sol": ORDERS}
    notes = {
        (str(item["file_path"]), str(item["matched_pattern"])): str(item["signer_note"])
        for item in scan_deployed_source_set(sources, "Orders").findings
    }
    assert notes[("Orders.sol", "SignatureChecker.")] == (
        "The called code accepts a secp256k1 signature from a key holder, or asks a contract "
        f"signer through ERC-1271. Library function isValidSignatureNow {KEY_FIRST_TEXT}"
    )
    asked_at = _line_of(CHECKER_KEY_FIRST, "signer.staticcall(")
    assert notes[("SignatureChecker.sol", "ECDSA.")] == (
        "Recovers the signer of a secp256k1 signature. Library function isValidSignatureNow "
        f"also reaches an ERC-1271 check (line {asked_at}). "
        f"Library function isValidSignatureNow {KEY_FIRST_TEXT}"
    )
    assert notes[("ECDSA.sol", "ecrecover")] == (
        "Recovers the signer of a secp256k1 signature. Every external or public function of "
        "Orders that reaches this line also reaches an ERC-1271 check."
    )


def test_the_note_for_code_first_says_what_was_seen() -> None:
    sources = {"ECDSA.sol": ECDSA, "SignatureChecker.sol": CHECKER_CODE_FIRST, "Orders.sol": ORDERS}
    (note,) = [
        str(item["signer_note"])
        for item in scan_deployed_source_set(sources, "Orders").findings
        if item["matched_pattern"] == "SignatureChecker."
    ]
    assert note.endswith(f" Library function isValidSignatureNow {CODE_FIRST_TEXT}")


def test_a_long_function_name_is_cut_in_the_sentence_on_the_order() -> None:
    name = "v" * 200
    source = (
        "contract C {\n"
        f"    function {name}(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r,"
        " bytes32 s) external view {\n"
        "        if (ecrecover(h, v, r, s) == a) return;\n"
        "        require(IERC1271(a).isValidSignature(h, sig) == MAGIC);\n"
        "    }\n"
        "}\n"
    )
    findings = scan_solidity_source(source)
    assert [item["signer_order"] for item in findings] == [KEY_FIRST, KEY_FIRST]
    for item in findings:
        note = str(item["signer_note"])
        assert note.endswith(f" Function {'v' * 64}... {KEY_FIRST_TEXT}")
        assert name not in note
        assert len(note) <= MAX_SIGNER_NOTE_CHARS


def test_a_note_that_would_be_too_long_keeps_the_order_and_leaves_the_sentence_out() -> None:
    source = _both("if (ecrecover(h, v, r, s) == a) return;", ASK)
    orders = _real_orders(source)
    functions = signer_support.find_functions(_prepared(source))
    holder = (0, _prepared(source).index("        if (ecrecover"))
    short = SignerAnswer(KEY_OR_CONTRACT, "Short.")
    longest = MAX_SIGNER_NOTE_CHARS - len(f" Function verify {KEY_FIRST_TEXT}")
    fits = SignerAnswer(KEY_OR_CONTRACT, "x" * longest)
    too_long = SignerAnswer(KEY_OR_CONTRACT, "x" * (longest + 1))

    assert signer_support._with_order(short, holder, orders, functions) == SignerAnswer(
        KEY_OR_CONTRACT, f"Short. Function verify {KEY_FIRST_TEXT}", KEY_FIRST
    )
    kept = signer_support._with_order(fits, holder, orders, functions)
    assert (len(kept.note), kept.order) == (MAX_SIGNER_NOTE_CHARS, KEY_FIRST)
    cut = signer_support._with_order(too_long, holder, orders, functions)
    assert (cut.note, cut.order) == (too_long.note, KEY_FIRST)


def test_the_note_limit_of_the_scanner_is_that_of_the_schema() -> None:
    assert signer_support._MAX_NOTE_CHARS == MAX_SIGNER_NOTE_CHARS


# --- One function that holds both checks ---------------------------------------------------------

HEAD = (
    "function verify(address a, address b, bytes32 h, bytes memory sig, uint8 v, bytes32 r,"
    " bytes32 s) public view"
)
RECOVER = "require(ecrecover(h, v, r, s) == a);"
ASK = "require(IERC1271(a).isValidSignature(h, sig) == MAGIC);"


def _both(*lines: str, before: str = "", after: str = "", head: str = HEAD) -> str:
    body = "".join(f"        {line}\n" for line in lines)
    return f"contract C {{\n{before}    {head} {{\n{body}    }}\n{after}}}\n"


def _prepared(source: str) -> str:
    return prepare_source_for_scan(source)


def _real_orders(source: str) -> CheckOrders:
    """The reader the scanner builds for ``source``, with its two checks as findings."""
    prepared = _prepared(source)
    units = signer_support._units({"": prepared})
    functions = [function for unit in units.values() for function in unit.functions]
    reach = signer_support._Reach(units, functions)
    checks: dict[int, list[tuple[int, bool, bool]]] = {}
    sinks: dict[str, dict[int, tuple[str, int]]] = {"KEY": {}, "CONTRACT": {}}
    for index, function in enumerate(functions):
        for word, kind in (("ecrecover", "KEY"), ("isValidSignature", "CONTRACT")):
            at = prepared.find(word, function.body_start, function.body_end)
            if at >= 0:
                checks.setdefault(index, []).append((at, kind == "KEY", kind == "CONTRACT"))
                sinks[kind][index] = ("", 1)
    entries = [index for index, function in enumerate(functions) if function.is_entry]
    paths = {
        "KEY": signer_support._Paths(reach, entries, sinks["CONTRACT"]),
        "CONTRACT": signer_support._Paths(reach, entries, sinks["KEY"]),
    }
    return signer_support._check_orders(units, functions, reach, paths, checks)


def test_key_then_contract_is_key_first() -> None:
    assert _orders(_both(RECOVER, ASK)) == [KEY_FIRST, KEY_FIRST]


def test_contract_then_key_with_no_code_test_is_not_read() -> None:
    """As the Safe does: the signature says which check applies, and the code is not tested."""
    source = _both("if (v == 0) {", ASK, "} else {", RECOVER, "}")
    assert [found[2:] for found in _found(source)] == [
        (KEY_OR_CONTRACT, NOT_READ),
        (KEY_OR_CONTRACT, NOT_READ),
    ]


@pytest.mark.parametrize(
    "test",
    [
        "a.code.length == 0",
        "a.code.length > 0",
        "address(a).code.length == 0",
        "a . code . length == 0",
        "a.codehash == EMPTY",
        "a.codehash != bytes32(0)",
        "isContract(a)",
        "!isContract(a)",
        "_isContract(a)",
        "Address.isContract(a)",
        "a.isContract()",
        "AddressUpgradeable.isContract (a)",
    ],
)
def test_each_way_of_testing_an_account_s_code_is_seen(test: str) -> None:
    key_branch = _both(f"if ({test}) {{", RECOVER, "} else {", ASK, "}")
    contract_branch = _both(f"if ({test}) {{", ASK, "} else {", RECOVER, "}")
    assert _orders(key_branch) == [CODE_FIRST, CODE_FIRST]
    assert _orders(contract_branch) == [CODE_FIRST, CODE_FIRST]


@pytest.mark.parametrize(
    "line",
    [
        "uint256 size; assembly { size := extcodesize(a) }",
        "bytes32 codeHash; assembly { codeHash := extcodehash(a) }",
        "assembly { if iszero(extcodesize (a)) { revert(0, 0) } }",
        "bool hasCode = a.code.length > 0;",
    ],
)
def test_a_code_test_on_a_line_of_its_own_before_the_checks_is_seen(line: str) -> None:
    assert _orders(_both(line, RECOVER, ASK)) == [CODE_FIRST, CODE_FIRST]


@pytest.mark.parametrize(
    "test",
    [
        "isContractSigner(a)",
        "isContractSignatureSigner(a)",
        "notisContract(a)",
        "my_isContract(a)",
        "wasContract(a)",
        "a.bytecode.length == 0",
        "a.code_length == 0",
        "code.length == 0",
        "a.code.lengthy == 0",
        "a.codehashes == 0",
        "lib.extcodesize(a) == 0",
        "myextcodesize(a) == 0",
        "extcodesize == 0",
        "a.balance == 0",
        "sig.length == 65",
    ],
)
def test_what_only_looks_like_a_code_test_is_not_one(test: str) -> None:
    assert _orders(_both(f"if ({test}) {{ revert(); }}", RECOVER, ASK)) == [KEY_FIRST, KEY_FIRST]


def test_a_code_test_in_a_comment_or_a_string_is_not_one() -> None:
    source = _both(
        "// if (a.code.length == 0) the key is tried",
        'string memory why = "a.code.length == 0";',
        "/* extcodesize(a) */",
        RECOVER,
        ASK,
    )
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]


@pytest.mark.parametrize(
    ("lines", "expected"),
    [
        # Before both lines.
        (("if (a.code.length == 0) {", RECOVER, "}", ASK), CODE_FIRST),
        # Between the two, and after both.
        ((RECOVER, "if (a.code.length == 0) revert();", ASK), KEY_FIRST),
        ((RECOVER, ASK, "if (a.code.length == 0) revert();"), KEY_FIRST),
        # On the line of the first check: before it, and after it.
        (("if (a.code.length == 0) " + RECOVER, ASK), CODE_FIRST),
        ((RECOVER + " if (a.code.length == 0) revert();", ASK), KEY_FIRST),
        (("if (a.code.length > 0) " + ASK, RECOVER), CODE_FIRST),
        ((ASK + " if (a.code.length > 0) revert();", RECOVER), NOT_READ),
    ],
)
def test_where_the_code_test_is_written_decides(lines: tuple[str, ...], expected: str) -> None:
    assert _orders(_both(*lines)) == [expected, expected]


def test_a_code_test_in_another_function_does_not_count() -> None:
    before = "    function other(address a) external view { require(a.code.length == 0); }\n"
    after = "    function later(address a) external view { require(a.code.length == 0); }\n"
    assert _orders(_both(RECOVER, ASK, before=before, after=after)) == [KEY_FIRST, KEY_FIRST]


def test_a_code_test_in_the_header_of_the_function_does_not_count() -> None:
    """A modifier that turns contracts away is about the caller, and is not read."""
    before = "    modifier onlyKeys() { require(msg.sender.code.length == 0); _; }\n"
    source = _both(RECOVER, ASK, before=before, head=f"{HEAD} onlyKeys")
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]


def test_both_checks_on_one_line_are_not_put_in_order() -> None:
    line = "require(ecrecover(h, v, r, s) == a || IERC1271(a).isValidSignature(h, sig) == MAGIC);"
    assert [found[2:] for found in _found(_both(line))] == [
        (KEY_OR_CONTRACT, NOT_READ),
        (KEY_OR_CONTRACT, NOT_READ),
    ]
    ternary = (
        "return a.code.length == 0 ? ecrecover(h, v, r, s) == a : "
        "IERC1271(a).isValidSignature(h, sig) == MAGIC;"
    )
    assert _orders(_both(ternary)) == [NOT_READ, NOT_READ]


def test_the_first_line_of_each_kind_is_the_one_that_counts() -> None:
    source = _both(RECOVER, ASK, RECOVER, "if (a.code.length == 0) revert();", ASK)
    assert _orders(source) == [KEY_FIRST] * 4


# --- A test of the code in a helper --------------------------------------------------------------

HAS_CODE = (
    "    function _hasCode(address account) internal view returns (bool) {\n"
    "        uint256 size;\n"
    "        assembly { size := extcodesize(account) }\n"
    "        return size > 0;\n"
    "    }\n"
)


def test_a_short_helper_that_tests_the_code_is_a_code_test() -> None:
    source = _both("if (_hasCode(a)) {", ASK, "} else {", RECOVER, "}", after=HAS_CODE)
    assert _orders(source) == [CODE_FIRST, CODE_FIRST]


def test_a_helper_called_after_a_code_test_does_not_move_it() -> None:
    source = _both(
        "if (a.code.length == 0) {",
        RECOVER,
        "} else {",
        ASK,
        "}",
        "if (_hasCode(a)) revert();",
        after=HAS_CODE,
    )
    assert _orders(source) == [CODE_FIRST, CODE_FIRST]


def test_a_helper_called_first_counts_when_the_body_tests_the_code_later() -> None:
    source = _both(
        "if (_hasCode(a)) {",
        ASK,
        "} else {",
        RECOVER,
        "}",
        "require(a.code.length == 0);",
        after=HAS_CODE,
    )
    assert _orders(source) == [CODE_FIRST, CODE_FIRST]


def test_a_contract_check_before_and_after_the_key_is_contract_first() -> None:
    assert _orders(_both(ASK, RECOVER, ASK)) == [NOT_READ, NOT_READ, NOT_READ]


def test_a_helper_called_after_the_first_check_is_not_a_code_test_before_it() -> None:
    source = _both(RECOVER, "if (_hasCode(a)) revert();", ASK, after=HAS_CODE)
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]


@pytest.mark.parametrize(("extra", "read"), [(0, True), (1, False)])
def test_a_helper_longer_than_the_limit_is_not_a_code_test(extra: int, read: bool) -> None:
    body = "uint256 size; assembly { size := extcodesize(account) } return size > 0;"
    padding = " " * (MAX_TEST_HELPER_CHARS + extra - len(body) - 1)
    helper = (
        f"    function _hasCode(address account) internal view returns (bool) {{{body}{padding}}}\n"
    )
    source = _both("if (_hasCode(a)) {", ASK, "} else {", RECOVER, "}", after=helper)
    assert _orders(source) == [CODE_FIRST if read else NOT_READ] * 2


def test_a_helper_that_tests_the_code_through_another_function_is_not_followed() -> None:
    helpers = (
        "    function _isAccount(address account) internal view returns (bool) {\n"
        "        return _hasCode(account);\n"
        "    }\n" + HAS_CODE
    )
    source = _both("if (_isAccount(a)) {", RECOVER, "}", ASK, after=helpers)
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]


def test_a_helper_that_holds_no_code_test_is_not_one() -> None:
    helper = (
        "    function _hasCode(address account) internal view returns (bool) {\n"
        "        return account != address(0);\n"
        "    }\n"
    )
    source = _both("if (_hasCode(a)) {", RECOVER, "}", ASK, after=helper)
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]


def test_a_function_that_leads_to_a_check_is_not_a_code_test() -> None:
    """It tests the code and recovers: the line is a key line, and nothing comes before it."""
    helper = (
        "    function _recovered(address a, bytes32 h, uint8 v, bytes32 r, bytes32 s)"
        " internal view returns (bool) {\n"
        "        if (a.code.length > 0) return false;\n"
        "        return ecrecover(h, v, r, s) == a;\n"
        "    }\n"
    )
    source = _both("if (_recovered(a, h, v, r, s)) return;", ASK, after=helper)
    assert _found(source) == [
        (4, "isValidSignature", KEY_OR_CONTRACT, KEY_FIRST),
        (8, "ecrecover", KEY_OR_CONTRACT, NOT_READ),
    ]


# --- Answers that have no order ------------------------------------------------------------------


def test_a_key_only_check_has_no_order_and_keeps_its_note() -> None:
    (finding,) = scan_solidity_source(_both("if (a.code.length == 0) {", RECOVER, "}"))
    assert (finding["signer_support"], finding["signer_order"]) == (KEY_ONLY, NOT_READ)
    assert finding["signer_note"] == (
        "Recovers the signer of a secp256k1 signature. Function verify reaches this line and "
        "no ERC-1271 check: a contract account cannot be the signer this line recovers."
    )


def test_a_contract_only_check_has_no_order_and_keeps_its_note() -> None:
    (finding,) = scan_solidity_source(_both("if (a.code.length > 0) {", ASK, "}"))
    assert (finding["signer_support"], finding["signer_order"]) == (CONTRACT_ONLY, NOT_READ)
    assert finding["signer_note"] == (
        "Asks the signer contract through ERC-1271. Function verify reaches this line and no "
        "key recovery: only a contract signer can pass this line."
    )


def test_two_checks_for_two_signers_have_no_order() -> None:
    """Each stands alone, so neither is an alternative to the other."""
    source = _both(RECOVER, ASK.replace("IERC1271(a)", "IERC1271(b)"))
    findings = scan_solidity_source(source)
    assert [(item["signer_support"], item["signer_order"]) for item in findings] == [
        (KEY_ONLY, NOT_READ),
        (CONTRACT_ONLY, NOT_READ),
    ]
    assert all("tries the key first" not in str(item["signer_note"]) for item in findings)


def test_a_library_on_its_own_is_read_and_one_the_contract_does_not_reach_is_not() -> None:
    library = (
        "library Both {\n"
        "    function ok(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r, bytes32 s)"
        " internal view returns (bool) {\n"
        "        if (ecrecover(h, v, r, s) == a) return true;\n"
        "        return IERC1271(a).isValidSignature(h, sig) == MAGIC;\n"
        "    }\n"
        "}\n"
    )
    # A function that holds both checks accepts either whoever calls it.
    assert [found[2:] for found in _found(library)] == [
        (KEY_OR_CONTRACT, KEY_FIRST),
        (KEY_OR_CONTRACT, KEY_FIRST),
    ]
    unused = {"Both.sol": library, "Token.sol": "contract Token { function f() external {} }\n"}
    assert _in_set(unused, "Token") == {
        ("Both.sol", "ecrecover"): {(NOT_REACHED, NOT_READ)},
        ("Both.sol", "isValidSignature"): {(NOT_REACHED, NOT_READ)},
    }
    used = {
        "Both.sol": library,
        "Token.sol": (
            "contract Token {\n"
            "    function f(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r, bytes32 s)"
            " external view {\n"
            "        require(Both.ok(a, h, sig, v, r, s));\n"
            "    }\n"
            "}\n"
        ),
    }
    assert _in_set(used, "Token") == {
        ("Both.sol", "ecrecover"): {(KEY_OR_CONTRACT, KEY_FIRST)},
        ("Both.sol", "isValidSignature"): {(KEY_OR_CONTRACT, KEY_FIRST)},
    }


def test_a_recovery_in_a_library_scanned_alone_has_no_order() -> None:
    assert [found[2:] for found in _found(ECDSA)] == [(CALLERS_UNKNOWN, NOT_READ)]


def test_every_finding_has_an_order_and_only_an_accepting_one_has_one_read() -> None:
    sources = {"ECDSA.sol": ECDSA, "SignatureChecker.sol": CHECKER_CODE_FIRST, "Orders.sol": ORDERS}
    for found in (
        scan_deployed_source_set(sources, "Orders").findings,
        scan_solidity_source(SEAPORT),
        scan_solidity_source(ECDSA),
        scan_solidity_source(
            "contract P { function f() external { P256.verify(h, r, s, x, y); } }"
        ),
    ):
        assert found
        for item in found:
            assert item["signer_order"] in ORDER_VALUES
            if item["signer_support"] != KEY_OR_CONTRACT:
                assert item["signer_order"] == NOT_READ


# --- A line that calls a checker -----------------------------------------------------------------


def test_a_call_to_a_checker_that_is_not_in_the_sources_has_no_order() -> None:
    assert _found(ORDERS) == [(3, "SignatureChecker.", KEY_OR_CONTRACT, NOT_READ)]
    assert _in_set({"Orders.sol": ORDERS}, "Orders") == {
        ("Orders.sol", "SignatureChecker."): {(KEY_OR_CONTRACT, NOT_READ)},
    }


def test_a_call_to_a_checker_in_the_same_file_gets_its_order() -> None:
    one_file = _file(ECDSA, CHECKER_CODE_FIRST, ORDERS)
    by_pattern = {found[1]: found[2:] for found in _found(one_file)}
    assert by_pattern["SignatureChecker."] == (KEY_OR_CONTRACT, CODE_FIRST)
    assert by_pattern["ECDSA."] == (KEY_OR_CONTRACT, CODE_FIRST)


KEY_FIRST_BODY = (
    "        (address who, ) = ECDSA.tryRecover(h, sig);\n"
    "        if (who == a) return true;\n"
    "        return IERC1271(a).isValidSignature(h, sig) == MAGIC;\n"
)
CODE_FIRST_BODY = (
    "        if (a.code.length > 0) return IERC1271(a).isValidSignature(h, sig) == MAGIC;\n"
    + ("        (address who, ) = ECDSA.tryRecover(h, sig);\n        return who == a;\n")
)
CONTRACT_FIRST_BODY = (
    "        if (IERC1271(a).isValidSignature(h, sig) == MAGIC) return true;\n"
    "        (address who, ) = ECDSA.tryRecover(h, sig);\n"
    "        return who == a;\n"
)
ONE_LINE_BODY = (
    "        (address who, ) = ECDSA.tryRecover(h, sig); return who == a ||"
    " IERC1271(a).isValidSignature(h, sig) == MAGIC;\n"
)
_SIGNATURE = "(address a, bytes32 h, bytes memory sig) internal view returns (bool)"
APP = (
    "contract App {\n"
    "    function run(address a, bytes32 h, bytes memory sig) external view {\n"
    "        require(SignatureChecker.isValidSignatureNow(a, h, sig));\n"
    "    }\n"
    "}\n"
)


def _passing(name: str, *callees: str) -> str:
    calls = " || ".join(f"{callee}(a, h, sig)" for callee in callees)
    return f"    function {name}{_SIGNATURE} {{\n        return {calls};\n    }}\n"


def _wrapped(count: int, body: str = KEY_FIRST_BODY, library: str = "SignatureChecker") -> str:
    """A checker whose entry reaches its two checks through ``count`` functions that pass on."""
    names = ["isValidSignatureNow", *(f"pass{number}" for number in range(count)), "both"]
    passing = "".join(
        _passing(name, callee) for name, callee in zip(names, names[1:], strict=False)
    )
    return f"library {library} {{\n{passing}    function both{_SIGNATURE} {{\n{body}    }}\n}}\n"


def _app_order(*libraries: str, app: str = APP) -> str:
    """The order of the line of ``run`` that calls a checker."""
    sources = {"ECDSA.sol": ECDSA, "App.sol": app}
    sources.update({f"Lib{number}.sol": text for number, text in enumerate(libraries)})
    scan = scan_deployed_source_set(sources, "App")
    (found,) = [
        (str(item["signer_support"]), str(item["signer_order"]))
        for item in scan.findings
        if item["file_path"] == "App.sol"
    ]
    assert found[0] == KEY_OR_CONTRACT
    return found[1]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (KEY_FIRST_BODY, KEY_FIRST),
        (CODE_FIRST_BODY, CODE_FIRST),
        (CONTRACT_FIRST_BODY, NOT_READ),
        (ONE_LINE_BODY, NOT_READ),
    ],
)
def test_a_line_gets_the_order_of_the_checker_through_functions_that_pass_on(
    body: str, expected: str
) -> None:
    for count in (0, 1, 2, 5):
        assert _app_order(_wrapped(count, body)) == expected


def test_functions_are_followed_up_to_the_limit_and_no_further() -> None:
    # The entry of the checker, the functions that pass on, and the one with the two checks.
    assert _app_order(_wrapped(MAX_FOLLOWED_FUNCTIONS - 2)) == KEY_FIRST
    assert _app_order(_wrapped(MAX_FOLLOWED_FUNCTIONS - 1)) == NOT_READ
    assert _app_order(_wrapped(MAX_FOLLOWED_FUNCTIONS + 5)) == NOT_READ


def test_functions_that_call_each_other_in_a_circle_are_read_once() -> None:
    circle = _wrapped(2).replace(
        "return pass1(a, h, sig);", "return pass1(a, h, sig) || isValidSignatureNow(a, h, sig);"
    )
    assert circle != _wrapped(2)
    assert _app_order(circle) == KEY_FIRST
    # A circle that never comes to a check has nothing to put in order.
    nowhere = _wrapped(2).replace("return both(a, h, sig);", "return pass0(a, h, sig);")
    scan = scan_deployed_source_set({"ECDSA.sol": ECDSA, "Lib.sol": nowhere, "App.sol": APP}, "App")
    assert [item["signer_order"] for item in scan.findings if item["file_path"] == "App.sol"] == [
        NOT_READ
    ]


def test_a_line_that_reaches_two_checkers_with_two_orders_has_none() -> None:
    app = APP.replace(
        "SignatureChecker.isValidSignatureNow(a, h, sig)",
        "SignatureChecker.isValidSignatureNow(a, h, sig)"
        " || NewChecker.isValidSignatureNow(a, h, sig)",
    )
    old = _wrapped(1, KEY_FIRST_BODY)
    assert _app_order(old, _wrapped(1, CODE_FIRST_BODY, "NewChecker"), app=app) == NOT_READ
    assert _app_order(old, _wrapped(3, KEY_FIRST_BODY, "NewChecker"), app=app) == KEY_FIRST
    code = _wrapped(0, CODE_FIRST_BODY)
    assert _app_order(code, _wrapped(2, CODE_FIRST_BODY, "NewChecker"), app=app) == CODE_FIRST
    assert _app_order(code, _wrapped(2, ONE_LINE_BODY, "NewChecker"), app=app) == NOT_READ


def test_a_function_that_passes_on_to_two_orders_has_none() -> None:
    two = (
        "library SignatureChecker {\n"
        + _passing("isValidSignatureNow", "first", "second")
        + f"    function first{_SIGNATURE} {{\n{KEY_FIRST_BODY}    }}\n"
        + f"    function second{_SIGNATURE} {{\n{CODE_FIRST_BODY}    }}\n"
        + "}\n"
    )
    assert _app_order(two) == NOT_READ
    assert _app_order(two.replace(CODE_FIRST_BODY, KEY_FIRST_BODY)) == KEY_FIRST


def test_a_line_with_a_check_of_its_own_beside_a_checker_is_not_given_the_checker_s_order() -> None:
    """The line tries a key itself, whatever the checker it also calls does."""
    app = (
        "contract App {\n"
        "    function run(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r, bytes32 s)"
        " external view {\n"
        "        require(ecrecover(h, v, r, s) == a"
        " || SignatureChecker.isValidSignatureNow(a, h, sig));\n"
        "    }\n"
        "}\n"
    )
    scan = scan_deployed_source_set(
        {"ECDSA.sol": ECDSA, "Lib.sol": _wrapped(0, CODE_FIRST_BODY), "App.sol": app}, "App"
    )
    assert [
        (item["matched_pattern"], item["signer_support"], item["signer_order"])
        for item in scan.findings
        if item["file_path"] == "App.sol"
    ] == [
        ("ecrecover", KEY_OR_CONTRACT, NOT_READ),
        ("SignatureChecker.", KEY_OR_CONTRACT, NOT_READ),
    ]


def test_a_line_that_also_calls_a_function_of_one_kind_is_not_given_the_checker_s_order() -> None:
    app = APP.replace(
        "require(SignatureChecker.isValidSignatureNow(a, h, sig));",
        "(address who, ) = ECDSA.tryRecover(h, sig); require(who == a"
        " || SignatureChecker.isValidSignatureNow(a, h, sig));",
    )
    scan = scan_deployed_source_set(
        {"ECDSA.sol": ECDSA, "Lib.sol": _wrapped(0, CODE_FIRST_BODY), "App.sol": app}, "App"
    )
    assert {
        str(item["signer_order"]) for item in scan.findings if item["file_path"] == "App.sol"
    } == {NOT_READ}


# --- The reader, on its own ----------------------------------------------------------------------


class Fake:
    """Functions given as data: for each, its calls, its checks and the offsets of its lines."""

    def __init__(
        self,
        calls: dict[int, list[tuple[int, list[int]]]],
        finds: dict[int, list[tuple[int, bool, bool]]],
        keys: Collection[int],
        contracts: Collection[int],
        *,
        sources: dict[int, str] | None = None,
        cost: int = 1,
        costs: dict[int, int] | None = None,
    ) -> None:
        self.calls, self.finds = calls, finds
        self.sources = sources or {}
        self.asked: list[int] = []
        self.cost = cost
        self.costs = costs or {}
        self.reading = Reading(
            cost_of=self._cost_of,
            body_of=lambda index: (
                self.sources.get(index, ""),
                0,
                len(self.sources.get(index, "")),
            ),
            # A line is ten characters long.
            line_start_of=lambda _index, offset: offset - offset % 10,
            calls_of=lambda index: self.calls.get(index, []),
            finds_of=lambda index: self.finds.get(index, []),
            leads_to_key=keys,
            leads_to_contract=contracts,
        )

    def _cost_of(self, index: int) -> int:
        self.asked.append(index)
        return self.costs.get(index, self.cost)

    def orders(self, budget: int = 1_000) -> CheckOrders:
        return CheckOrders(self.reading, budget)


def test_reader_gives_the_order_of_a_function_to_its_two_lines() -> None:
    fake = Fake({}, {0: [(5, True, False), (25, False, True)]}, {0}, {0})
    orders = fake.orders()
    assert orders.of_line(0, 0) == Placed(KEY_FIRST, 0)
    assert orders.of_line(0, 20) == Placed(KEY_FIRST, 0)
    assert orders.of_line(0, 10) is None
    assert orders.of_line(0, 30) is None


def test_reader_reads_a_function_once() -> None:
    fake = Fake({}, {0: [(5, True, False), (25, False, True)]}, {0}, {0})
    orders = fake.orders()
    for _ in range(3):
        orders.of_line(0, 0)
        orders.of_line(0, 20)
    assert fake.asked == [0]


def test_reader_has_no_order_for_a_function_it_was_not_given_checks_for() -> None:
    assert Fake({}, {}, set(), set()).orders().of_line(0, 0) is None


def test_reader_needs_a_line_of_each_kind() -> None:
    only_key = Fake({}, {0: [(5, True, False), (25, True, False)]}, {0}, set())
    only_contract = Fake({}, {0: [(5, False, True)]}, set(), {0})
    assert only_key.orders().of_line(0, 0) is None
    assert only_contract.orders().of_line(0, 0) is None


def test_reader_does_not_order_a_line_that_holds_both_kinds_itself() -> None:
    fake = Fake({}, {0: [(5, True, False), (7, False, True)]}, {0}, {0})
    assert fake.orders().of_line(0, 0) is None
    one = Fake({}, {0: [(5, True, True), (25, False, True)]}, {0}, {0})
    assert one.orders().of_line(0, 0) is None
    assert one.orders().of_line(0, 20) is None


def test_reader_takes_a_call_for_what_its_targets_lead_to() -> None:
    # Function 0 calls 1 (a key recovery) on its first line and 2 (a contract check) on its third.
    fake = Fake({0: [(3, [1]), (22, [2])]}, {}, {0, 1}, {0, 2})
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 0)
    turned = Fake({0: [(3, [2]), (22, [1])]}, {}, {0, 1}, {0, 2})
    assert turned.orders().of_line(0, 0) is None


def test_reader_sees_a_code_test_in_the_body() -> None:
    body = "if (a.code.length == 0) {" + " " * 40
    fake = Fake({}, {0: [(35, False, True), (55, True, False)]}, {0}, {0}, sources={0: body})
    assert fake.orders().of_line(0, 30) == Placed(CODE_FIRST, 0)
    assert fake.orders().of_line(0, 50) == Placed(CODE_FIRST, 0)


def test_reader_reads_the_code_test_only_inside_the_body() -> None:
    source = "a.code.length; { key; ask; } a.code.length"
    fake = Fake({}, {0: [(17, True, False), (22, False, True)]}, {0}, {0})
    fake.reading = Reading(
        cost_of=fake.reading.cost_of,
        body_of=lambda _index: (source, 15, 28),
        line_start_of=lambda _index, offset: offset,
        calls_of=fake.reading.calls_of,
        finds_of=fake.reading.finds_of,
        leads_to_key={0},
        leads_to_contract={0},
    )
    assert fake.orders().of_line(0, 17) == Placed(KEY_FIRST, 0)


def test_reader_takes_a_short_called_function_for_a_code_test() -> None:
    helper = "return a.code.length > 0;"
    calls = {0: [(2, [9]), (15, [1]), (25, [2])]}
    fake = Fake(calls, {}, {0, 1}, {0, 2}, sources={9: helper})
    assert fake.orders().of_line(0, 10) == Placed(CODE_FIRST, 0)
    plain = Fake(calls, {}, {0, 1}, {0, 2}, sources={9: "return a != address(0);"})
    assert plain.orders().of_line(0, 10) == Placed(KEY_FIRST, 0)
    late = Fake({0: [(15, [1]), (17, [9]), (25, [2])]}, {}, {0, 1}, {0, 2}, sources={9: helper})
    assert late.orders().of_line(0, 10) == Placed(KEY_FIRST, 0)


def test_reader_does_not_count_a_call_written_before_the_body() -> None:
    helper = "return a.code.length > 0;"
    fake = Fake({0: [(-5, [9]), (15, [1]), (25, [2])]}, {}, {0, 1}, {0, 2}, sources={9: helper})
    assert fake.orders().of_line(0, 10) == Placed(KEY_FIRST, 0)


def test_reader_follows_a_line_to_the_function_where_the_checks_come_together() -> None:
    # 0 calls 1, which calls 2, where a key line comes before a contract line.
    calls = {0: [(3, [1])], 1: [(3, [2])]}
    finds = {2: [(5, True, False), (25, False, True)]}
    fake = Fake(calls, finds, {0, 1, 2}, {0, 1, 2})
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 2)
    assert fake.orders().of_line(1, 0) == Placed(KEY_FIRST, 2)


def test_reader_has_no_order_past_its_budget() -> None:
    calls = {0: [(3, [1])], 1: [(3, [2])]}
    finds = {2: [(5, True, False), (25, False, True)]}
    enough = Fake(calls, finds, {0, 1, 2}, {0, 1, 2}, cost=10)
    assert enough.orders(budget=30).of_line(0, 0) == Placed(KEY_FIRST, 2)
    short = Fake(calls, finds, {0, 1, 2}, {0, 1, 2}, cost=10)
    orders = short.orders(budget=29)
    assert orders.of_line(0, 0) is None
    # Nothing is read once the budget is used up, however small the next function is.
    assert orders.of_line(2, 0) is None
    assert Fake(calls, finds, {0, 1, 2}, {0, 1, 2}, cost=10).orders(budget=9).of_line(0, 0) is None


def test_reader_charges_a_called_helper_to_the_budget() -> None:
    helper = "return a.code.length > 0;"
    calls = {0: [(2, [9]), (15, [1]), (25, [2])]}
    with_room = Fake(calls, {}, {0, 1}, {0, 2}, sources={9: helper})
    assert with_room.orders(budget=1 + len(helper)).of_line(0, 10) == Placed(CODE_FIRST, 0)
    without = Fake(calls, {}, {0, 1}, {0, 2}, sources={9: helper})
    assert without.orders(budget=len(helper)).of_line(0, 10) == Placed(KEY_FIRST, 0)


def test_reader_names_the_first_function_when_several_agree() -> None:
    calls = {0: [(3, [5, 4])]}
    finds = {
        4: [(5, True, False), (25, False, True)],
        5: [(5, True, False), (25, False, True)],
    }
    fake = Fake(calls, finds, {0, 4, 5}, {0, 4, 5})
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 4)


def test_reader_has_no_order_when_two_functions_disagree() -> None:
    calls = {0: [(3, [4, 5])]}
    finds = {
        4: [(5, True, False), (25, False, True)],
        5: [(35, True, False), (45, False, True)],
    }
    fake = Fake(calls, finds, {0, 4, 5}, {0, 4, 5}, sources={5: "if (a.code.length == 0) {"})
    assert fake.orders().of_line(0, 0) is None


# Two lines of function 4, a key line before a contract line: the two come together, key first.
_TOGETHER = [(5, True, False), (25, False, True)]


def test_reader_keeps_the_first_code_test_when_a_helper_is_called_later() -> None:
    helper = "return a.code.length > 0;"
    body = "a.code.length" + " " * 40
    calls = {0: [(15, [1]), (25, [2]), (35, [9])]}
    fake = Fake(calls, {}, {0, 1}, {0, 2}, sources={0: body, 9: helper})
    assert fake.orders().of_line(0, 10) == Placed(CODE_FIRST, 0)


def test_reader_takes_a_helper_called_before_a_code_test_in_the_body() -> None:
    helper = "return a.code.length > 0;"
    body = " " * 40 + "a.code.length"
    calls = {0: [(2, [9]), (15, [1]), (25, [2])]}
    fake = Fake(calls, {}, {0, 1}, {0, 2}, sources={0: body, 9: helper})
    assert fake.orders().of_line(0, 10) == Placed(CODE_FIRST, 0)


def test_reader_does_not_take_a_function_that_leads_to_a_check_for_a_code_test() -> None:
    """Function 9 tests the code and holds both checks: a call to it is a line of both kinds."""
    helper = "return a.code.length > 0;"
    calls = {0: [(2, [9]), (15, [1]), (25, [2])]}
    fake = Fake(calls, {}, {0, 1, 9}, {0, 2, 9}, sources={9: helper})
    assert fake.orders().of_line(0, 10) == Placed(KEY_FIRST, 0)
    assert fake.orders().of_line(0, 20) == Placed(KEY_FIRST, 0)


def test_reader_does_not_count_a_code_test_written_where_the_first_check_is() -> None:
    body = "isContract(a)" + " " * 30
    fake = Fake({}, {0: [(0, True, False), (25, False, True)]}, {0}, {0}, sources={0: body})
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 0)
    after = Fake({}, {0: [(1, True, False), (25, False, True)]}, {0}, {0}, sources={0: body})
    assert after.orders().of_line(0, 0) == Placed(CODE_FIRST, 0)


def test_reader_leaves_a_line_of_both_kinds_out_of_the_order() -> None:
    before = Fake({}, {0: [(5, True, True), (15, True, False), (25, False, True)]}, {0}, {0})
    assert before.orders().of_line(0, 10) == Placed(KEY_FIRST, 0)
    assert before.orders().of_line(0, 0) is None
    turned = Fake({}, {0: [(5, True, True), (15, False, True), (25, True, False)]}, {0}, {0})
    assert turned.orders().of_line(0, 10) is None


def test_reader_takes_the_first_line_of_each_kind() -> None:
    contract_first = Fake(
        {}, {0: [(5, False, True), (15, True, False), (25, False, True)]}, {0}, {0}
    )
    assert contract_first.orders().of_line(0, 10) is None
    key_first = Fake({}, {0: [(5, True, False), (15, False, True), (25, True, False)]}, {0}, {0})
    assert key_first.orders().of_line(0, 20) == Placed(KEY_FIRST, 0)


def test_reader_measures_a_code_test_against_the_first_thing_on_the_line() -> None:
    """A call at 8 and a check at 2 on one line: a test at 5 comes after the line's first check."""
    body = "     .code.length" + " " * 30
    fake = Fake(
        {0: [(8, [1])]}, {0: [(2, True, False), (25, False, True)]}, {0, 1}, {0}, sources={0: body}
    )
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 0)
    late = Fake(
        {0: [(2, [1])]}, {0: [(8, True, False), (25, False, True)]}, {0, 1}, {0}, sources={0: body}
    )
    assert late.orders().of_line(0, 0) == Placed(KEY_FIRST, 0)
    both_after = Fake(
        {0: [(8, [1])]}, {0: [(7, True, False), (25, False, True)]}, {0, 1}, {0}, sources={0: body}
    )
    assert both_after.orders().of_line(0, 0) == Placed(CODE_FIRST, 0)


def test_reader_keeps_both_kinds_of_a_line_whatever_comes_last_on_it() -> None:
    # A key line, then a line with a key check and a contract check: nothing to put in order.
    key_last = Fake({}, {0: [(5, True, False), (15, False, True), (17, True, False)]}, {0}, {0})
    contract_last = Fake(
        {}, {0: [(5, True, False), (15, True, False), (17, False, True)]}, {0}, {0}
    )
    assert key_last.orders().of_line(0, 0) is None
    assert contract_last.orders().of_line(0, 0) is None
    # The same with the mixed line first and a contract line after it.
    for mixed in ([(5, False, True), (7, True, False)], [(5, True, False), (7, False, True)]):
        fake = Fake({}, {0: [*mixed, (15, False, True)]}, {0}, {0})
        assert fake.orders().of_line(0, 10) is None


def test_reader_does_not_pass_a_line_on_when_it_also_reaches_a_function_of_one_kind() -> None:
    finds = {4: _TOGETHER}
    alone = Fake({0: [(5, [4])]}, finds, {0, 1, 4}, {0, 4})
    assert alone.orders().of_line(0, 0) == Placed(KEY_FIRST, 4)
    with_key = Fake({0: [(3, [1]), (5, [4])]}, finds, {0, 1, 4}, {0, 4})
    assert with_key.orders().of_line(0, 0) is None
    one_call = Fake({0: [(5, [1, 4])]}, finds, {0, 1, 4}, {0, 4})
    assert one_call.orders().of_line(0, 0) is None


def test_reader_takes_a_call_that_reaches_a_check_through_any_of_its_targets() -> None:
    # The call at 3 may mean function 1, which recovers a key, or function 7, which does nothing.
    fake = Fake({0: [(3, [1, 7]), (25, [7, 2])]}, {}, {0, 1}, {0, 2})
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 0)


def test_reader_has_no_order_when_one_of_the_functions_cannot_be_read() -> None:
    calls = {0: [(3, [4, 5])]}
    finds = {4: _TOGETHER, 5: _TOGETHER}
    every = {0, 4, 5}
    assert Fake(calls, finds, every, every, cost=10).orders(budget=30).of_line(0, 0) == Placed(
        KEY_FIRST, 4
    )
    assert Fake(calls, finds, every, every, cost=10).orders(budget=29).of_line(0, 0) is None


def test_reader_has_no_order_when_one_of_the_functions_has_none_read() -> None:
    calls = {0: [(3, [4, 5])]}
    contract_first = [(5, False, True), (25, True, False)]
    every = {0, 4, 5}
    assert (
        Fake(calls, {4: contract_first, 5: _TOGETHER}, every, every).orders().of_line(0, 0) is None
    )
    assert (
        Fake(calls, {4: _TOGETHER, 5: contract_first}, every, every).orders().of_line(0, 0) is None
    )


def test_reader_has_no_order_when_a_function_is_said_to_lead_to_both_and_shows_neither() -> None:
    calls = {0: [(3, [4, 5])]}
    every = {0, 4, 5}
    assert Fake(calls, {5: _TOGETHER}, every, every).orders().of_line(0, 0) is None
    assert Fake(calls, {4: _TOGETHER}, every, every).orders().of_line(0, 0) is None


def test_reader_passes_through_a_function_that_also_has_a_line_of_one_kind() -> None:
    """Function 1 recovers a key of its own on one line and calls the checker on another."""
    calls = {0: [(3, [1])], 1: [(3, [9]), (15, [4])]}
    fake = Fake(calls, {4: _TOGETHER}, {0, 1, 4, 9}, {0, 1, 4})
    assert fake.orders().of_line(0, 0) == Placed(KEY_FIRST, 4)
    assert fake.orders().of_line(1, 10) == Placed(KEY_FIRST, 4)
    assert fake.orders().of_line(1, 0) is None


def test_reader_reads_nothing_more_once_a_function_was_too_much_for_the_budget() -> None:
    finds = {0: _TOGETHER, 1: _TOGETHER, 3: _TOGETHER}
    every = {0, 1, 3}
    fake = Fake({}, finds, every, every, costs={0: 10, 1: 10, 3: 1})
    orders = fake.orders(budget=15)
    assert orders.of_line(0, 0) == Placed(KEY_FIRST, 0)
    assert orders.of_line(1, 0) is None
    assert orders.of_line(3, 0) is None
    # With room for it, the small one is read.
    roomy = Fake({}, finds, every, every, costs={0: 10, 1: 10, 3: 1}).orders(budget=15)
    assert roomy.of_line(0, 0) == Placed(KEY_FIRST, 0)
    assert roomy.of_line(3, 0) == Placed(KEY_FIRST, 3)


def test_reader_charges_a_called_function_once_however_often_it_is_called() -> None:
    plain = "return a != address(0);"
    calls = {0: [(1, [9]), (2, [9]), (3, [9]), (15, [1]), (25, [2])]}
    finds = {3: _TOGETHER}
    fake = Fake(calls, finds, {0, 1, 3}, {0, 2, 3}, sources={9: plain})
    orders = fake.orders(budget=1 + len(plain) + 1)
    assert orders.of_line(0, 10) == Placed(KEY_FIRST, 0)
    assert orders.of_line(3, 0) == Placed(KEY_FIRST, 3)


def test_the_scanner_charges_each_function_it_reads_to_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _both(RECOVER, ASK)
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]
    monkeypatch.setattr(signer_support, "_ORDER_SCAN_FIXED", 0)
    # Reading the function costs its source once, for turning to it, and its own length.
    monkeypatch.setattr(signer_support, "_ORDER_SCAN_FACTOR", 2)
    assert _orders(source) == [KEY_FIRST, KEY_FIRST]
    monkeypatch.setattr(signer_support, "_ORDER_SCAN_FACTOR", 1)
    assert _orders(source) == [NOT_READ, NOT_READ]
    monkeypatch.setattr(signer_support, "_ORDER_SCAN_FACTOR", 0)
    findings = scan_solidity_source(source)
    assert [item["signer_order"] for item in findings] == [NOT_READ, NOT_READ]
    assert [item["signer_support"] for item in findings] == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]
    assert all("tries the key first" not in str(item["signer_note"]) for item in findings)


def test_the_values_are_stable_and_the_schema_has_the_same() -> None:
    assert ORDER_VALUES == ("KEY_FIRST", "CODE_FIRST", "NOT_READ")
    assert list(ORDER_VALUES) == [member.value for member in SignerOrder]
    assert (KEY_FIRST, CODE_FIRST, NOT_READ) == ORDER_VALUES
    assert set(signer_support._ORDER_TEXT) == {KEY_FIRST, CODE_FIRST}


# --- The schema ----------------------------------------------------------------------------------


def _finding(**fields: object) -> CryptographicFinding:
    return CryptographicFinding(
        file_path="A.sol",
        line_number=3,
        primitive_type=PrimitiveType.ECDSA,
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern="ecrecover",
        sink_line="ecrecover(h, v, r, s);",
        context_window="ecrecover(h, v, r, s);",
        **fields,  # type: ignore[arg-type]
    )


def test_a_finding_of_a_report_has_no_order_read_when_none_is_given() -> None:
    assert _finding().signer_order is SignerOrder.NOT_READ


@pytest.mark.parametrize("order", list(SignerOrder))
def test_a_finding_of_a_report_round_trips_with_its_order(order: SignerOrder) -> None:
    finding = _finding(signer_support=SignerSupport.KEY_OR_CONTRACT, signer_order=order)
    assert finding.signer_order is order
    assert CryptographicFinding.model_validate_json(finding.model_dump_json()) == finding
    assert json.loads(finding.model_dump_json())["signer_order"] == order.value


@pytest.mark.parametrize("order", ["", "key_first", "KEY", "ECDSA_FIRST", None, 0, 1, [], {}])
def test_a_finding_of_a_report_refuses_an_order_that_is_not_one(order: object) -> None:
    with pytest.raises(ValidationError):
        _finding(signer_order=order)


def _sink(**fields: object) -> dict[str, object]:
    return {
        "source": "A.sol",
        "line": 3,
        "pattern": "ecrecover",
        "signer_support": "KEY_OR_CONTRACT",
        "note": "Why.",
        **fields,
    }


def test_a_stored_sink_without_an_order_loads_with_none_read() -> None:
    assert SurveySink.model_validate(_sink()).order is SignerOrder.NOT_READ


@pytest.mark.parametrize("order", list(SignerOrder))
def test_a_stored_sink_round_trips_with_its_order(order: SignerOrder) -> None:
    sink = SurveySink.model_validate(_sink(order=order.value))
    assert sink.order is order
    assert SurveySink.model_validate_json(sink.model_dump_json()) == sink
    assert json.loads(sink.model_dump_json())["order"] == order.value


@pytest.mark.parametrize("order", ["", "key_first", "KEY", "ECDSA_FIRST", None, 0, 1, [], {}])
def test_a_stored_sink_refuses_an_order_that_is_not_one(order: object) -> None:
    with pytest.raises(ValidationError):
        SurveySink.model_validate(_sink(order=order))


def test_a_stored_sink_refuses_a_key_it_does_not_know() -> None:
    with pytest.raises(ValidationError):
        SurveySink.model_validate(_sink(signer_order="KEY_FIRST"))


def test_the_published_survey_was_stored_before_the_order_and_still_loads() -> None:
    text = SURVEY_RESULTS_PATH.read_text(encoding="utf-8")
    assert '"order"' not in text
    survey = Survey.model_validate_json(text)
    sinks = [
        sink for record in survey.records for found in record.contracts for sink in found.sinks
    ]
    assert sinks
    assert {sink.order for sink in sinks} == {SignerOrder.NOT_READ}


TOP = "0x" + "ab" * 20


def test_a_surveyed_address_carries_the_order_of_each_sink() -> None:
    sources = {
        "ECDSA.sol": ECDSA,
        "SignatureChecker.sol": 'import "./ECDSA.sol";\n' + CHECKER_CODE_FIRST,
        "Orders.sol": 'import "./SignatureChecker.sol";\n' + ORDERS,
    }
    record = {
        "match": "exact_match",
        "chainId": "1",
        "address": TOP,
        "sources": {name: {"content": text} for name, text in sources.items()},
        "compilation": {
            "language": "Solidity",
            "name": "Orders",
            "fullyQualifiedName": "Orders.sol:Orders",
            "compilerSettings": {"remappings": []},
        },
        "proxyResolution": {"isProxy": False, "proxyType": None, "implementations": []},
    }

    def get(url: str) -> Reply:
        assert url == contract_url(1, TOP)
        return Reply(status=200, body=json.dumps(record).encode("utf-8"))

    surveyed = survey_address(SelectionEntry(rank=1, address=TOP, transactions=1), 1, get=get)
    assert surveyed.status == Status.SCANNED
    (found,) = surveyed.contracts
    assert {(sink.source, sink.pattern): sink.order for sink in found.sinks} == {
        ("ECDSA.sol", "ecrecover"): SignerOrder.NOT_READ,
        ("SignatureChecker.sol", "ECDSA."): SignerOrder.CODE_FIRST,
        ("SignatureChecker.sol", "isValidSignature"): SignerOrder.NOT_READ,
        ("Orders.sol", "SignatureChecker."): SignerOrder.CODE_FIRST,
    }
    assert '"order":"CODE_FIRST"' in surveyed.model_dump_json()


def test_the_page_scanner_gives_the_order_of_each_finding() -> None:
    outcome = json.loads(scan_to_json(_both(RECOVER, ASK), "C.sol"))
    assert outcome["ok"] is True
    assert [finding["signer_order"] for finding in outcome["findings"]] == [KEY_FIRST, KEY_FIRST]


# --- The module ----------------------------------------------------------------------------------


def test_the_module_imports_the_standard_library_only() -> None:
    text = (REPO_ROOT / "src" / "scanner" / "check_order.py").read_text(encoding="utf-8")
    modules: set[str] = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(str(node.module).split(".")[0])
    assert modules == {"__future__", "re", "collections", "dataclasses"}
    assert set(check_order.__all__) == {
        "CODE_FIRST",
        "KEY_FIRST",
        "MAX_FOLLOWED_FUNCTIONS",
        "MAX_TEST_HELPER_CHARS",
        "NOT_READ",
        "ORDER_VALUES",
        "CheckOrders",
        "Placed",
        "Reading",
    }


def test_the_limits_are_what_the_notes_say() -> None:
    assert (MAX_TEST_HELPER_CHARS, MAX_FOLLOWED_FUNCTIONS) == (512, 32)
    assert (signer_support._ORDER_SCAN_FACTOR, signer_support._ORDER_SCAN_FIXED) == (8, 1_000_000)


# --- Shapes written to be slow -------------------------------------------------------------------


def _many_functions() -> str:
    one = (
        "    function f{n}(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r, bytes32 s)"
        " external view {{\n"
        "        if (a.code.length == 0) {{ require(ecrecover(h, v, r, s) == a); }}\n"
        "        else {{ require(IERC1271(a).isValidSignature(h, sig) == MAGIC); }}\n"
        "    }}\n"
    )
    count = HOSTILE_CHARS // len(one.format(n=0)) + 1
    return "contract C {\n" + "".join(one.format(n=n) for n in range(count)) + "}\n"


def _long_chain() -> str:
    count = HOSTILE_CHARS // len(_passing("pass10000", "pass10001")) + 1
    return _file(ECDSA, _wrapped(count), APP)


def _many_calls_on_one_line() -> str:
    calls = " || ".join(
        ["SignatureChecker.isValidSignatureNow(a, h, sig)"] * (HOSTILE_CHARS // 50 + 1)
    )
    app = APP.replace("SignatureChecker.isValidSignatureNow(a, h, sig)", calls)
    return _file(ECDSA, _wrapped(1), app)


def _many_helpers() -> str:
    helper = (
        "    function t{n}(address a) internal view returns (bool) {{"
        " return a.code.length > 0; }}\n"
    )
    test = "        if (t{n}(a)) revert();\n"
    count = HOSTILE_CHARS // len(helper.format(n=1000) + test.format(n=1000)) + 1
    return (
        "contract C {\n"
        "    function run(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r, bytes32 s)"
        " external view {\n"
        "        require(ecrecover(h, v, r, s) == a);\n"
        + "".join(test.format(n=n) for n in range(count))
        + "        require(IERC1271(a).isValidSignature(h, sig) == MAGIC);\n"
        "    }\n" + "".join(helper.format(n=n) for n in range(count)) + "}\n"
    )


def _many_overloads() -> str:
    one = (
        "    function isValidSignatureNow(address a, bytes32 h, bytes memory sig, uint{bits} x)"
        " internal view returns (bool) {{\n"
        "        if (a.code.length == 0) return ecrecover(h, 27, 0, 0) == a;\n"
        "        return IERC1271(a).isValidSignature(h, sig) == MAGIC;\n"
        "    }}\n"
    )
    caller = (
        "    function run{n}(address a, bytes32 h, bytes memory sig) external view {{\n"
        "        require(SignatureChecker.isValidSignatureNow(a, h, sig, 1));\n"
        "    }}\n"
    )
    count = HOSTILE_CHARS // (len(one.format(bits=8)) + len(caller.format(n=100))) + 1
    overloads = "".join(one.format(bits=8 * (n % 32 + 1)) for n in range(count))
    callers = "".join(caller.format(n=n) for n in range(count))
    return f"library SignatureChecker {{\n{overloads}}}\ncontract C {{\n{callers}}}\n"


def _one_long_line() -> str:
    filler = " + ".join(["1"] * (HOSTILE_CHARS // 4))
    return (
        "contract C {\n"
        "    function run(address a, bytes32 h, bytes memory sig, uint8 v, bytes32 r, bytes32 s)"
        " external view {\n"
        f"        uint256 n = {filler}; if (a.code.length == 0) revert();"
        " require(ecrecover(h, v, r, s) == a);\n"
        "        require(IERC1271(a).isValidSignature(h, sig) == MAGIC);\n"
        "    }\n"
        "}\n"
    )


# For each shape: the order every finding of a label must have.
HOSTILE_SHAPES = {
    "many-functions-that-hold-both-checks": (
        _many_functions,
        {"ecrecover": CODE_FIRST, "isValidSignature": CODE_FIRST},
    ),
    # The line that calls the checker is too far from the two checks to be given their order.
    "a-long-chain-of-functions-that-pass-on": (
        _long_chain,
        {"SignatureChecker.": NOT_READ, "ECDSA.": KEY_FIRST, "isValidSignature": KEY_FIRST},
    ),
    "many-calls-on-one-line": (
        _many_calls_on_one_line,
        {"SignatureChecker.": KEY_FIRST, "ECDSA.": KEY_FIRST},
    ),
    # Every helper is called after the key line, so none is a test before it.
    "many-helpers-that-test-the-code": (
        _many_helpers,
        {"ecrecover": KEY_FIRST, "isValidSignature": KEY_FIRST},
    ),
    # A call that may mean hundreds of functions is not followed into all of them.
    "many-overloads-called-many-times": (
        _many_overloads,
        {"SignatureChecker.": NOT_READ, "ecrecover": CODE_FIRST, "isValidSignature": CODE_FIRST},
    ),
    "a-code-test-far-along-one-line": (
        _one_long_line,
        {"ecrecover": CODE_FIRST, "isValidSignature": CODE_FIRST},
    ),
}


@pytest.mark.parametrize("shape", sorted(HOSTILE_SHAPES))
def test_hostile_shape_is_scanned_within_the_time_budget(shape: str) -> None:
    build, expected = HOSTILE_SHAPES[shape]
    source = build()
    assert len(source) >= HOSTILE_CHARS * 0.9

    started = time.perf_counter()
    findings = scan_solidity_source(source)
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_BUDGET_SECONDS, f"{shape}: {elapsed:.2f}s for {len(source)} characters"
    for pattern, order in expected.items():
        found = {
            str(item["signer_order"]) for item in findings if item["matched_pattern"] == pattern
        }
        assert found == {order}, pattern


def test_many_helpers_called_before_the_checks_are_read_within_the_time_budget() -> None:
    source = _many_helpers()
    key = "        require(ecrecover(h, v, r, s) == a);\n"
    ask = "        require(IERC1271(a).isValidSignature(h, sig) == MAGIC);\n"
    moved = source.replace(key, "").replace(ask, key + ask)
    assert moved != source and moved.index("if (t0(a))") < moved.index("ecrecover")

    started = time.perf_counter()
    findings = scan_solidity_source(moved)
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_BUDGET_SECONDS
    assert [item["signer_order"] for item in findings] == [CODE_FIRST, CODE_FIRST]


def test_reader_stops_at_the_limit_on_functions_followed() -> None:
    # Each function calls the next; the checks come together in the last.
    def chain(length: int) -> Fake:
        calls = {index: [(3, [index + 1])] for index in range(length)}
        finds = {length: [(5, True, False), (25, False, True)]}
        every = set(range(length + 1))
        return Fake(calls, finds, every, every)

    assert chain(MAX_FOLLOWED_FUNCTIONS).orders().of_line(0, 0) == Placed(
        KEY_FIRST, MAX_FOLLOWED_FUNCTIONS
    )
    assert chain(MAX_FOLLOWED_FUNCTIONS + 1).orders().of_line(0, 0) is None


def test_reader_ends_on_a_circle_of_calls() -> None:
    calls: dict[int, list[tuple[int, list[int]]]] = {0: [(3, [1])], 1: [(3, [2])], 2: [(3, [0, 1])]}
    every = {0, 1, 2}
    assert Fake(calls, {}, every, every).orders().of_line(0, 0) is None


def test_reader_takes_targets_in_any_container() -> None:
    """A set, a tuple or a generator of targets reads the same."""
    finds = {4: [(5, True, False), (25, False, True)]}

    def calls_as(kind: type) -> Fake:
        fake = Fake({}, finds, {0, 4}, {0, 4})
        targets: Iterable[int] = kind([4])
        fake.calls = {0: [(3, targets)]}  # type: ignore[dict-item]
        return fake

    for kind in (list, tuple, set, frozenset):
        assert calls_as(kind).orders().of_line(0, 0) == Placed(KEY_FIRST, 4)


# --- What the README says ------------------------------------------------------------------------


def test_readme_gives_the_three_values_and_what_the_order_cannot_see() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("### Which check is tried first")
    section = readme[start : readme.index("### Hostile input")]
    for value in ORDER_VALUES:
        assert (
            len([line for line in section.splitlines() if line.startswith(f"| `{value}` |")]) == 1
        )
    assert "A line answered `KEY_OR_CONTRACT` also carries `signer_order`." in section
    assert "as EIP-7702 allows, is still open to that key at this contract" in section
    assert "would be read as `CODE_FIRST`" in section
    assert f"followed into at most {MAX_FOLLOWED_FUNCTIONS} of them" in section
    for test in (
        "`.code.length`",
        "`.codehash`",
        "`extcodesize`",
        "`extcodehash`",
        "`isContract(...)`",
    ):
        assert test in section


# --- A set of sources written to be slow ---------------------------------------------------------


def _checker_library(name: str, count: int, size: int) -> str:
    one = (
        "    function isValidSignatureNow{n}(address a, bytes32 h, bytes memory sig)\n"
        "        internal view returns (bool)\n"
        "    {{\n"
        "        if (ecrecover(h, 27, 0, 0) == a) return true;\n"
        "        return IERC1271(a).isValidSignature(h, sig) == MAGIC;\n"
        "    }}\n"
    )
    body = "".join(one.format(n=n) for n in range(count))
    padding = "// " + "x" * 96 + "\n"
    return f"library {name} {{\n{body}}}\n" + padding * max(0, (size - len(body)) // len(padding))


def test_a_set_that_turns_from_one_large_source_to_another_stays_within_the_time_budget() -> None:
    """Each line of the contract calls into the other of two large libraries.

    Turning to another source can cost its whole length, so the reading stops
    at its budget and the lines after that have no order read.
    """
    count = 400
    lines = "".join(
        f"        require(SignatureChecker.isValidSignatureNow{n}(a, h, sig));\n"
        f"        require(SignatureCheckerLib.isValidSignatureNow{n}(a, h, sig));\n"
        for n in range(count)
    )
    app = (
        "contract App {\n"
        "    function run(address a, bytes32 h, bytes memory sig) external view {\n"
        f"{lines}    }}\n"
        "}\n"
    )
    sources = {
        "App.sol": app,
        "B.sol": _checker_library("SignatureChecker", count, HOSTILE_CHARS),
        "C.sol": _checker_library("SignatureCheckerLib", count, HOSTILE_CHARS),
    }
    assert sum(len(text) for text in sources.values()) >= 2 * HOSTILE_CHARS

    started = time.perf_counter()
    scan = scan_deployed_source_set(sources, "App")
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_BUDGET_SECONDS, f"{elapsed:.2f}s"
    in_app = [str(item["signer_order"]) for item in scan.findings if item["file_path"] == "App.sol"]
    assert len(in_app) == 2 * count
    assert in_app[0] == KEY_FIRST
    assert in_app[-1] == NOT_READ
    # Once the budget is used up nothing more is read.
    assert in_app == sorted(in_app, key=[KEY_FIRST, NOT_READ].index)
    assert {str(item["signer_support"]) for item in scan.findings} == {KEY_OR_CONTRACT}


# --- A check chosen by a byte of the signature (#214) -------------------------------------------


def _chosen_by_a_byte(first: str, second: str) -> str:
    return (
        "contract C {\n"
        "    function check(address signer, bytes32 h, bytes memory sig, uint8 v, bytes32 r, "
        "bytes32 s) public view {\n"
        "        uint8 kind = uint8(sig[sig.length - 1]);\n"
        "        if (kind == 1) {\n"
        f"            {first}\n"
        "        } else if (kind == 2) {\n"
        f"            {second}\n"
        "        } else {\n"
        "            revert();\n"
        "        }\n"
        "    }\n"
        "}\n"
    )


def test_check_chosen_by_a_signature_byte_is_read_by_the_order_of_its_branches() -> None:
    """Neither check is tried first there, and the answer follows how the code is laid out."""
    recover = "require(ecrecover(h, v, r, s) == signer);"
    ask = "require(IERC1271(signer).isValidSignature(h, sig) == MAGIC);"
    assert _found(_chosen_by_a_byte(recover, ask)) == [
        (5, "ecrecover", KEY_OR_CONTRACT, KEY_FIRST),
        (7, "isValidSignature", KEY_OR_CONTRACT, KEY_FIRST),
    ]
    assert _found(_chosen_by_a_byte(ask, recover)) == [
        (5, "isValidSignature", KEY_OR_CONTRACT, NOT_READ),
        (7, "ecrecover", KEY_OR_CONTRACT, NOT_READ),
    ]
    (note, _other) = [
        str(item["signer_note"]) for item in scan_solidity_source(_chosen_by_a_byte(recover, ask))
    ]
    assert note.endswith(
        "Function check tries the key first: the key recovery comes before the "
        "ERC-1271 check, and no test of an account's code comes before it."
    )


def test_readme_says_how_a_check_chosen_by_a_signature_byte_is_read() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    limits = readme[readme.index("What the order cannot see:") : readme.index("### Hostile input")]
    assert (
        "- **A check chosen by a byte of the signature is read by the order its branches are "
        "written in.**" in limits
    )
    assert (
        "The scanner still answers `KEY_FIRST` when the key branch is written first, and "
        "`NOT_READ` when the contract branch is." in limits
    )
    assert 'The words of the note, "tries the key first", do not describe it.' in limits
    assert limits.count("\n- **") == 6
