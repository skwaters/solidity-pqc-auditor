"""Tests for the signature length a contract signer is handed (``scanner.signature_length``).

A line that asks a contract signer was answered as accepting one whatever it
handed on. Code that packs ``r, s, v`` into the signature hands the signer
contract 65 bytes, which no post-quantum signature fits, and the difficulty
settled from the answer read LOW (issue #210).
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from deployed.survey import (
    ANSWERS_ADDED_LATER,
    UNSETTLED,
    KeyOnlyScope,
    SurveyedContract,
    SurveySummary,
    Verdict,
    key_only_scope,
    verdict_of,
)
from llm.guidance import SIGNER_PHRASES, against_the_scanner, build_guidance_prompt
from llm.reference_notes import load_reference_notes, notes_for_finding
from pipeline.report_markdown import SIGNER_SUPPORT_TEXT
from pipeline.web_scanner import build_bundle
from scanner import signature_length, signer_support
from scanner.brackets import bracket_map
from scanner.check_order import NOT_READ
from scanner.lexer import prepare_source_for_scan
from scanner.limits import MAX_CALL_SPAN, MAX_EXPRESSION_CHARS
from scanner.signature_length import (
    COMPACT_LENGTH,
    FIXED_LENGTHS,
    FULL_LENGTH,
    HOW_VALUES,
    PACKED,
    REQUIRED,
    SCAN_FACTOR,
    SCAN_FIXED,
    VALUES,
    FixedSignature,
    SignatureReader,
)
from scanner.signer_support import (
    CALLERS_UNKNOWN,
    CONTRACT_FIXED_LENGTH,
    CONTRACT_ONLY,
    KEY_ONLY,
    KEY_OR_CONTRACT,
    NOT_REACHED,
    SUPPORT_VALUES,
    SignerAnswer,
)
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source
from scanner.source_set import scan_deployed_source_set
from scanner.web import scan_to_json
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerOrder,
    SignerSupport,
    UsageCategory,
    settled_difficulty,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
HELDOUT = REPO_ROOT / "evals" / "heldout_dataset" / "sources"
TIME_BUDGET_SECONDS = 5.0

TOO_SHORT = "too short for a post-quantum signature"
PACKED_NOTE = (
    "The contract signer is handed a signature packed from the values of a secp256k1 "
    f"signature: 65 bytes, {TOO_SHORT}."
)
EITHER_NOTE = (
    "The called code accepts a secp256k1 signature from a key holder, or asks a contract "
    "signer through ERC-1271."
)


def _contract(*members: str) -> str:
    return "contract C {\n" + "".join(f"    {member}\n" for member in members) + "}\n"


def _found(source: str) -> list[dict[str, str | int]]:
    return scan_solidity_source(source)


def _supports(source: str) -> list[str]:
    return [str(finding["signer_support"]) for finding in _found(source)]


def _notes(source: str) -> list[str]:
    return [str(finding["signer_note"]) for finding in _found(source)]


def _checker(signature: str, *before: str) -> str:
    """A function that hands ``signature`` to a signature checker library."""
    return _contract(
        "function act(address signer, bytes32 h, bytes memory sig, uint8 v, bytes32 r, "
        "bytes32 s, bytes32 vs) external view {",
        *before,
        f"    require(SignatureChecker.isValidSignatureNow(signer, h, {signature}));",
        "}",
    )


def _ask(signature: str, *before: str) -> str:
    """A function that hands ``signature`` to the signer contract itself."""
    return _contract(
        "function act(address signer, bytes32 h, bytes memory sig, uint8 v, bytes32 r, "
        "bytes32 s, bytes32 vs) external view {",
        *before,
        f"    require(IERC1271(signer).isValidSignature(h, {signature}) == MAGIC);",
        "}",
    )


# --- The answer that was wrong ------------------------------------------------------------------


def test_checker_handed_packed_r_s_v_is_not_read_as_accepting_a_contract_signer() -> None:
    """Regression for issue #210: this line was ``KEY_OR_CONTRACT`` and settled LOW."""
    source = _contract(
        "function verify(Request memory request, Signature memory signature) internal {",
        "    if (",
        "        !SignatureChecker.isValidSignatureNow(",
        "            request.attester,",
        "            hash,",
        "            abi.encodePacked(signature.r, signature.s, signature.v)",
        "        )",
        "    ) {",
        "        revert InvalidSignature();",
        "    }",
        "}",
    )
    (finding,) = _found(source)
    assert finding["line_number"] == 4
    assert finding["signer_support"] == CONTRACT_FIXED_LENGTH != KEY_OR_CONTRACT
    assert finding["signer_note"] == f"{EITHER_NOTE} {PACKED_NOTE}"
    assert settled_difficulty(SignerSupport(str(finding["signer_support"]))) is (
        MigrationDifficulty.HIGH
    )


def test_checker_handed_the_whole_signature_still_accepts_a_contract_signer() -> None:
    source = _checker("sig")
    assert _supports(source) == [KEY_OR_CONTRACT]
    assert _notes(source) == [EITHER_NOTE]


# --- A signature packed from the values ---------------------------------------------------------


@pytest.mark.parametrize(
    ("packed", "length"),
    [
        ("abi.encodePacked(r, s, v)", 65),
        ("abi.encodePacked(v, r, s)", 65),
        ("abi.encodePacked(sig.r, sig.s, sig.v)", 65),
        ("abi.encodePacked(request.signature.r, request.signature.s, request.signature.v)", 65),
        ("abi.encodePacked(_r, _s, _v)", 65),
        ("abi.encodePacked(r_, s_, v_)", 65),
        ("abi.encodePacked(R, S, V)", 65),
        ("abi.encodePacked(r, s, uint8(v))", 65),
        ("abi.encodePacked( r , s , bytes1( v ) )", 65),
        ("abi . encodePacked(r, s, v)", 65),
        ("bytes.concat(r, s, bytes1(v))", 65),
        ("abi.encodePacked(r, vs)", 64),
        ("abi.encodePacked(sig.r, sig.vs)", 64),
        ("bytes.concat(r, vs)", 64),
    ],
)
def test_packing_of_the_values_fixes_the_length(packed: str, length: int) -> None:
    for source in (_checker(packed), _ask(packed)):
        assert _supports(source) == [CONTRACT_FIXED_LENGTH]
        (note,) = _notes(source)
        assert note.endswith(
            "The contract signer is handed a signature packed from the values of a secp256k1 "
            f"signature: {length} bytes, {TOO_SHORT}."
        )
    assert length in FIXED_LENGTHS


@pytest.mark.parametrize(
    "signature",
    [
        "abi.encodePacked(r, s)",
        "abi.encodePacked(r, s, v, sig)",
        "abi.encodePacked(r, s, v, v)",
        "abi.encodePacked(r, r, v)",
        "abi.encodePacked(r, v)",
        "abi.encodePacked(vs)",
        "abi.encodePacked(a, b, c)",
        "abi.encodePacked(sigR, sigS, sigV)",
        "abi.encodePacked(r, s, v + 27)",
        "abi.encodePacked(r, s, uint8(uint256(v)))",
        "abi.encodePacked(r.x, s, v())",
        "abi.encodePacked(sig)",
        "abi.encodePacked()",
        "abi.encode(r, s, v)",
        "abi.encodePacked(r, s, v).slice(1)",
        "wrap(abi.encodePacked(r, s, v))",
        "abi.encodePacked(r, s, v), extra",
        "sig",
        "sig[1:]",
        "this.signature()",
        '""',
    ],
)
def test_anything_else_leaves_the_answer_as_it_was(signature: str) -> None:
    assert _supports(_ask(signature)) == [CONTRACT_ONLY]
    assert _supports(_checker(signature)) == [KEY_OR_CONTRACT]


def test_erc1271_check_handed_packed_values_was_contract_only() -> None:
    source = _ask("abi.encodePacked(r, s, v)")
    assert _supports(source) == [CONTRACT_FIXED_LENGTH]
    assert _notes(source) == [
        "Asks the signer contract through ERC-1271. Function act reaches this line and "
        f"no key recovery: only a contract signer can pass this line. {PACKED_NOTE}"
    ]
    assert _supports(_ask("sig")) == [CONTRACT_ONLY]


# --- A local name declared with the packed values -----------------------------------------------


def test_local_name_declared_with_the_packed_values_is_followed() -> None:
    source = _ask("packed", "    bytes memory packed = abi.encodePacked(r, s, v);")
    assert _supports(source) == [CONTRACT_FIXED_LENGTH]
    assert _notes(source)[0].endswith(PACKED_NOTE)
    assert _supports(_checker("packed", "    bytes memory packed = abi.encodePacked(r, vs);")) == [
        CONTRACT_FIXED_LENGTH
    ]


@pytest.mark.parametrize(
    "before",
    [
        # Written to again, so the value handed on may be another.
        ("bytes memory packed = abi.encodePacked(r, s, v);", "packed = sig;"),
        ("bytes memory packed = abi.encodePacked(r, s, v);", "(packed, h) = other();"),
        (
            "bytes memory packed = abi.encodePacked(r, s, v);",
            "{ (uint256 n, bytes memory packed) = other(); }",
        ),
        ("bytes memory packed = abi.encodePacked(r, s, v);", "assembly { packed := sig }"),
        # Not a declaration: the assignment may be inside a branch.
        ("bytes memory packed;", "packed = abi.encodePacked(r, s, v);"),
        ("bytes memory packed;", "if (v > 0) packed = abi.encodePacked(r, s, v);"),
        ("sig = abi.encodePacked(r, s, v);", "bytes memory packed = sig;"),
        # Declared with something else.
        ("bytes memory packed = abi.encodePacked(r, s, v, sig);",),
        ("bytes memory packed = abi.encode(r, s, v);",),
        ("bytes memory packed = sig;",),
        ("(bytes memory packed, uint256 n) = other();",),
        ("bytes memory other = abi.encodePacked(r, s, v);", "bytes memory packed = sig;"),
        ("bytes memory notpacked = abi.encodePacked(r, s, v);", "bytes memory packed = sig;"),
    ],
)
def test_local_name_that_may_hold_another_value_is_not_followed(before: tuple[str, ...]) -> None:
    lines = tuple(f"    {line}" for line in before)
    assert _supports(_ask("packed", *lines)) == [CONTRACT_ONLY]
    assert _supports(_checker("packed", *lines)) == [KEY_OR_CONTRACT]


@pytest.mark.parametrize(
    "other",
    [
        "unpacked = sig;",
        "request.packed = sig;",
        "bool same = packed == sig;",
        "bool longer = packed.length >= sig.length;",
        "(unpacked, h) = split(sig);",
        "(packed.r, h) = split(sig);",
    ],
)
def test_write_to_another_name_and_a_comparison_are_not_writes_to_the_local_name(
    other: str,
) -> None:
    before = ("    bytes memory packed = abi.encodePacked(r, s, v);", f"    {other}")
    assert _supports(_ask("packed", *before)) == [CONTRACT_FIXED_LENGTH]
    required = ("    require(sig.length == 65);", f"    {other.replace('packed', 'sig0')}")
    assert _supports(_ask("sig", *required)) == [CONTRACT_FIXED_LENGTH]


def test_declaration_after_the_check_is_not_the_value_handed_on() -> None:
    source = _contract(
        "bytes packed;",
        "function act(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) external {",
        "    require(IERC1271(signer).isValidSignature(h, packed) == MAGIC);",
        "    { bytes memory packed = abi.encodePacked(r, s, v); }",
        "}",
    )
    assert _supports(source) == [CONTRACT_ONLY]


def test_declaration_in_another_function_is_not_read() -> None:
    source = _contract(
        "function other(uint8 v, bytes32 r, bytes32 s) external pure {",
        "    bytes memory packed = abi.encodePacked(r, s, v);",
        "}",
        "function act(address signer, bytes32 h, bytes memory packed) external view {",
        "    require(IERC1271(signer).isValidSignature(h, packed) == MAGIC);",
        "}",
    )
    assert _supports(source) == [CONTRACT_ONLY]


# --- A checker call that takes the values --------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "length"),
    [
        ("SignatureCheckerLib.isValidSignatureNow(signer, h, v, r, s)", 65),
        ("SignatureCheckerLib.isValidSignatureNow(signer, h, r, vs)", 64),
        ("SignatureCheckerLib.isValidSignatureNow(signer, h, sig.v, sig.r, sig.s)", 65),
        ("SignatureCheckerLib.isValidSignatureNow(signer, h, uint8(v), r, s)", 65),
        ("SignatureCheckerLib.isValidERC1271SignatureNow(signer, h, r, vs)", 64),
        ("SignatureCheckerLib.isValidERC1271SignatureNow(signer, h, v, r, s)", 65),
    ],
)
def test_checker_overload_that_takes_the_values_fixes_the_length(call: str, length: int) -> None:
    source = _contract(
        "function act(address signer, bytes32 h, Sig memory sig, uint8 v, bytes32 r, bytes32 s, "
        "bytes32 vs) external view {",
        f"    require({call});",
        "}",
    )
    assert _supports(source) == [CONTRACT_FIXED_LENGTH]
    assert _notes(source)[0].endswith(
        "The call passes the values of a secp256k1 signature in place of a signature, so a "
        f"contract signer is handed {length} bytes, {TOO_SHORT}."
    )


def test_checker_written_on_the_signer_is_read_the_same_way() -> None:
    def source(call: str) -> str:
        return _contract(
            "using SignatureCheckerLib for address;",
            "function act(address signer, bytes32 h, bytes memory sig, uint8 v, bytes32 r, "
            "bytes32 s, bytes32 vs) external view {",
            f"    require({call});",
            "}",
        )

    assert _supports(source("signer.isValidSignatureNow(h, r, vs)")) == [CONTRACT_FIXED_LENGTH]
    assert _supports(source("signer.isValidSignatureNow(h, v, r, s)")) == [CONTRACT_FIXED_LENGTH]
    assert _supports(source("signer.isValidSignatureNow(h, abi.encodePacked(r, s, v))")) == [
        CONTRACT_FIXED_LENGTH
    ]
    assert _supports(source("signer.isValidSignatureNow(h, sig)")) == [KEY_OR_CONTRACT]


@pytest.mark.parametrize(
    "call",
    [
        # The values in another order are not an overload of the library.
        "SignatureCheckerLib.isValidSignatureNow(signer, h, r, s, v)",
        "SignatureCheckerLib.isValidSignatureNow(signer, h, vs, r)",
        # A signature that happens to be called s.
        "SignatureCheckerLib.isValidSignatureNow(signer, h, s)",
        # Nothing comes before the values, so they are not in place of a signature.
        "SignatureCheckerLib.isValidSignatureNow(v, r, s)",
        "SignatureCheckerLib.isValidSignatureNow(r, vs)",
        "SignatureCheckerLib.isValidSignatureNow(signer, h, sig)",
    ],
)
def test_checker_call_with_other_arguments_is_left(call: str) -> None:
    source = _contract(
        "function act(address signer, bytes32 h, bytes memory sig, uint8 v, bytes32 r, "
        "bytes32 s, bytes32 vs) external view {",
        f"    require({call});",
        "}",
    )
    assert _supports(source) == [KEY_OR_CONTRACT]


def test_erc1271_call_is_never_read_for_values_in_place_of_a_signature() -> None:
    """The standard's function takes a hash and a signature, so four arguments are another call."""
    source = _contract(
        "function act(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) external view {",
        "    require(IERC1271(signer).isValidSignature(h, v, r, s) == MAGIC);",
        "}",
    )
    assert _supports(source) == [CONTRACT_ONLY]


# --- A length the function requires --------------------------------------------------------------


@pytest.mark.parametrize(
    ("statement", "length"),
    [
        ('require(sig.length == 65, "length");', 65),
        ("require(sig.length == 65);", 65),
        ("require(sig.length==64);", 64),
        ("require(sig.length == 65 && signer != address(0));", 65),
        ("require ( sig . length == 65 , 'x' );", 65),
        ("if (sig.length != 65) revert BadLength();", 65),
        ("if (sig.length != 65) { revert BadLength(); }", 65),
        ("if (sig.length != 64) return;", 64),
        ("if(sig.length!=65){return;}", 65),
    ],
)
def test_length_required_before_the_check_fixes_it(statement: str, length: int) -> None:
    for source in (_checker("sig", f"    {statement}"), _ask("sig", f"    {statement}")):
        assert _supports(source) == [CONTRACT_FIXED_LENGTH]
        assert _notes(source)[0].endswith(
            f"The function lets through only a signature of {length} bytes before this check, "
            f"so a contract signer is handed {length} bytes, {TOO_SHORT}."
        )


@pytest.mark.parametrize(
    "statement",
    [
        # Another length, another test, another name.
        "require(sig.length == 66);",
        "require(sig.length == 650);",
        "require(sig.length >= 65);",
        "require(sig.length != 65);",
        "require(sig.length == 65 || signer.code.length > 0);",
        "require(other.length == 65);",
        "require(mysig.length == 65);",
        "require(sig.r.length == 65);",
        "require(sig.length == n);",
        "if (sig.length == 65) revert BadLength();",
        "if (sig.length != 65) emit Odd();",
        "if (sig.length != 65 && strict) revert BadLength();",
        "if (sig.length != 65) reverted = true;",
        "assert(sig.length == 65);",
        "_require(sig.length == 65);",
        "checks.require(sig.length == 65);",
        "elif (sig.length != 65) revert BadLength();",
        # Inside a branch, so another length gets through.
        "if (signer.code.length == 0) { require(sig.length == 65); }",
        "if (signer.code.length == 0) { if (sig.length != 65) revert BadLength(); }",
        "unchecked { require(sig.length == 65); }",
        "for (uint256 i; i < 1; ++i) { require(sig.length == 65); }",
    ],
)
def test_length_that_is_not_required_of_every_call_is_left(statement: str) -> None:
    assert _supports(_checker("sig", f"    {statement}")) == [KEY_OR_CONTRACT]
    assert _supports(_ask("sig", f"    {statement}")) == [CONTRACT_ONLY]


def test_length_required_after_the_check_is_left() -> None:
    source = _contract(
        "function act(address signer, bytes32 h, bytes memory sig) external view {",
        "    require(IERC1271(signer).isValidSignature(h, sig) == MAGIC);",
        "    require(sig.length == 65);",
        "}",
    )
    assert _supports(source) == [CONTRACT_ONLY]


def test_length_required_in_another_function_is_left() -> None:
    source = _contract(
        "function other(bytes memory sig) external pure {",
        "    require(sig.length == 65);",
        "}",
        "function act(address signer, bytes32 h, bytes memory sig) external view {",
        "    require(IERC1271(signer).isValidSignature(h, sig) == MAGIC);",
        "}",
    )
    assert _supports(source) == [CONTRACT_ONLY]


@pytest.mark.parametrize(
    "write",
    ["sig = other;", "(sig, h) = split(other);", "assembly { sig := other }"],
)
def test_length_required_of_a_name_the_function_writes_to_is_left(write: str) -> None:
    before = ("    require(sig.length == 65);", f"    {write}")
    assert _supports(_ask("sig", *before)) == [CONTRACT_ONLY]
    assert _supports(_ask("sig", before[0])) == [CONTRACT_FIXED_LENGTH]


def test_length_required_of_a_field_is_read_by_its_whole_name() -> None:
    def source(*before: str) -> str:
        return _contract(
            "function act(Request memory request, bytes32 h) external view {",
            *before,
            "    require(IERC1271(request.signer).isValidSignature(h, request.signature) == M);",
            "}",
        )

    required = "    require(request.signature.length == 65);"
    assert _supports(source(required)) == [CONTRACT_FIXED_LENGTH]
    assert _supports(source()) == [CONTRACT_ONLY]
    assert _supports(source("    require(request.data.length == 65);")) == [CONTRACT_ONLY]
    assert _supports(source(required, "    request = other;")) == [CONTRACT_ONLY]


# --- A key recovery beside such a check ---------------------------------------------------------


def _both(ask: str, *more: str) -> str:
    return _contract(
        "function verify(address signer, bytes32 h, bytes memory sig, uint8 v, bytes32 r, "
        "bytes32 s) public view {",
        "    if (signer.code.length != 0) {",
        f"        require(IERC1271(signer).isValidSignature(h, {ask}) == MAGIC);",
        "    } else {",
        "        require(ecrecover(h, v, r, s) == signer);",
        "    }",
        *more,
        "}",
    )


def test_key_recovery_beside_a_fixed_length_check_is_answered_with_it() -> None:
    source = _both("abi.encodePacked(r, s, v)")
    found = _found(source)
    assert [(f["line_number"], f["matched_pattern"], f["signer_support"]) for f in found] == [
        (4, "isValidSignature", CONTRACT_FIXED_LENGTH),
        (6, "ecrecover", CONTRACT_FIXED_LENGTH),
    ]
    assert _notes(source) == [
        "Asks the signer contract through ERC-1271. Function verify also holds a key "
        f"recovery (line 6). {PACKED_NOTE}",
        "Recovers the signer of a secp256k1 signature. Function verify also holds an "
        "ERC-1271 check (line 4). The ERC-1271 check in the same function (line 4) hands the "
        f"contract signer 65 bytes, {TOO_SHORT}.",
    ]


def test_fixed_length_answer_carries_no_order_of_the_two_checks() -> None:
    """The order is read for ``KEY_OR_CONTRACT`` alone, and its sentence is not in the note."""
    for finding in _found(_both("abi.encodePacked(r, s, v)")):
        assert finding["signer_order"] == NOT_READ
        assert "tests an account's code" not in str(finding["signer_note"])
    plain = _found(_both("sig"))
    assert [f["signer_support"] for f in plain] == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]
    assert {f["signer_order"] for f in plain} == {"CODE_FIRST"}


def test_key_recovery_stays_when_the_function_also_asks_with_the_whole_signature() -> None:
    source = _both(
        "abi.encodePacked(r, s, v)",
        "    require(IERC1271(signer).isValidSignature(h, sig) == MAGIC);",
    )
    assert [(f["line_number"], f["signer_support"]) for f in _found(source)] == [
        (4, CONTRACT_FIXED_LENGTH),
        (6, KEY_OR_CONTRACT),
        (8, KEY_OR_CONTRACT),
    ]


def test_key_recovery_stays_when_a_checker_in_the_function_takes_the_whole_signature() -> None:
    source = _both(
        "abi.encodePacked(r, s, v)",
        "    require(SignatureChecker.isValidSignatureNow(signer, h, sig));",
    )
    assert [(f["line_number"], f["signer_support"]) for f in _found(source)] == [
        (4, CONTRACT_FIXED_LENGTH),
        (6, KEY_OR_CONTRACT),
        (8, KEY_OR_CONTRACT),
    ]


def test_key_recovery_is_changed_by_checks_of_its_own_function_only() -> None:
    source = _contract(
        "function verify(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) public view {",
        "    if (signer.code.length != 0) {",
        "        _ask(signer, h, v, r, s);",
        "    } else {",
        "        require(ecrecover(h, v, r, s) == signer);",
        "    }",
        "}",
        "function _ask(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) internal view {",
        "    require(IERC1271(signer).isValidSignature(h, abi.encodePacked(r, s, v)) == MAGIC);",
        "}",
    )
    assert [(f["line_number"], f["signer_support"]) for f in _found(source)] == [
        (6, KEY_OR_CONTRACT),
        (10, CONTRACT_FIXED_LENGTH),
    ]


def test_key_recovery_alone_is_never_changed() -> None:
    source = _contract(
        "function verify(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) public view {",
        "    bytes memory packed = abi.encodePacked(r, s, v);",
        "    require(packed.length == 65);",
        "    require(ecrecover(h, v, r, s) == signer);",
        "}",
    )
    assert _supports(source) == [KEY_ONLY]


# --- Answers that say nothing about a contract signer are left -------------------------------


def test_check_no_function_reaches_keeps_its_answer() -> None:
    source = (
        "library L {\n"
        "    function ask(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) internal {\n"
        "        require(IERC1271(signer).isValidSignature(h, abi.encodePacked(r, s, v)) == M);\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == [CALLERS_UNKNOWN]


def test_check_for_another_party_than_the_key_recovery_is_fixed_alone() -> None:
    source = _contract(
        "function verify(Op memory u, bytes32 h, uint8 v, bytes32 r, bytes32 s) public view {",
        "    require(ecrecover(h, v, r, s) == u.signer);",
        "    require(IERC1271(u.target).isValidSignature(h, abi.encodePacked(r, s, v)) == MAGIC);",
        "}",
    )
    assert _supports(source) == [KEY_ONLY, CONTRACT_FIXED_LENGTH]


def test_deployed_contract_that_reaches_the_check_gets_the_answer_and_one_that_does_not() -> None:
    library = (
        "library Asks {\n"
        "    function ask(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) internal {\n"
        "        require(IERC1271(signer).isValidSignature(h, abi.encodePacked(r, s, v)) == M);\n"
        "    }\n"
        "    function check(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) internal {\n"
        "        require(SignatureChecker.isValidSignatureNow(signer, h, "
        "abi.encodePacked(r, s, v)));\n"
        "    }\n"
        "}\n"
    )
    uses = (
        "contract Uses {\n"
        "    function act(address a, bytes32 h, uint8 v, bytes32 r, bytes32 s) external {\n"
        "        Asks.ask(a, h, v, r, s);\n"
        "        Asks.check(a, h, v, r, s);\n"
        "    }\n"
        "}\n"
    )
    idle = "contract Idle {\n    function act() external {}\n}\n"
    sources = {"Asks.sol": library, "Uses.sol": uses, "Idle.sol": idle}
    reached = scan_deployed_source_set(sources, "Uses").findings
    assert [f["signer_support"] for f in reached] == [CONTRACT_FIXED_LENGTH, CONTRACT_FIXED_LENGTH]
    unreached = scan_deployed_source_set(sources, "Idle").findings
    assert [f["signer_support"] for f in unreached] == [NOT_REACHED, NOT_REACHED]


# --- The reader on its own ----------------------------------------------------------------------


def _read(source: str, line: int, body: tuple[int, int] | None = None) -> FixedSignature | None:
    """What the reader says of 1-based ``line`` of ``source``: its body is the whole text."""
    starts = [0]
    for index, char in enumerate(source):
        if char == "\n":
            starts.append(index + 1)
    start = starts[line - 1]
    end = starts[line] - 1 if line < len(starts) else len(source)
    whole = body or (source.index("{"), source.rindex("}"))
    return SignatureReader(source, lambda _start, _end: whole).fixed(start, end)


def test_reader_says_how_each_length_was_read() -> None:
    assert HOW_VALUES == (PACKED, VALUES, REQUIRED)
    assert (COMPACT_LENGTH, FULL_LENGTH) == FIXED_LENGTHS == (64, 65)
    assert _read("{ c.isValidSignature(h, abi.encodePacked(r, s, v)); }", 1) == FixedSignature(
        65, PACKED
    )
    assert _read("{ L.isValidSignatureNow(a, h, r, vs); }", 1) == FixedSignature(64, VALUES)
    assert _read("{\nrequire(sig.length == 64);\nc.isValidSignature(h, sig);\n}", 3) == (
        FixedSignature(64, REQUIRED)
    )
    assert _read("{ c.isValidSignature(h, sig); }", 1) is None


def test_reader_prefers_what_the_call_itself_shows() -> None:
    """Packed values in the call are read without the function, which may not be known."""
    source = "c.isValidSignature(h, abi.encodePacked(r, s, v));"
    reader = SignatureReader(source, lambda _start, _end: None)
    assert reader.fixed(0, len(source)) == FixedSignature(65, PACKED)
    named = "c.isValidSignature(h, sig);"
    assert SignatureReader(named, lambda _start, _end: None).fixed(0, len(named)) is None


@pytest.mark.parametrize(
    "line",
    [
        "",
        "uint256 x = 1;",
        # No call that is read.
        "abi.encodeWithSelector(IERC1271.isValidSignature.selector, h, abi.encodePacked(r, s, v));",
        "abi.encodeCall(IERC1271.isValidSignature, (h, abi.encodePacked(r, s, v)));",
        "myisValidSignature(h, abi.encodePacked(r, s, v));",
        # Two calls on one line may be about two signatures.
        "a.isValidSignature(h, abi.encodePacked(r, s, v)); b.isValidSignature(h, sig);",
        "a.isValidSignature(h, abi.encodePacked(r, s, v)); L.isValidSignatureNow(a, h, sig);",
        # Not the standard's two arguments.
        "a.isValidSignature(abi.encodePacked(r, s, v));",
        "a.isValidSignature(h, abi.encodePacked(r, s, v), extra);",
        "a.isValidSignature(h, extra, abi.encodePacked(r, s, v));",
        "L.isValidSignatureNow(abi.encodePacked(r, s, v));",
        # Brackets that never close.
        "a.isValidSignature(h, abi.encodePacked(r, s, v);",
        "a.isValidSignature(h, abi.encodePacked(r, s, v",
        "a.isValidSignature(",
    ],
)
def test_reader_gives_nothing_for_a_line_it_cannot_read(line: str) -> None:
    source = "{ " + line + "\n"
    assert (
        SignatureReader(source, lambda _start, _end: (0, len(source))).fixed(0, len(source) - 1)
        is None
    )


def test_reader_does_not_read_a_call_or_a_name_longer_than_the_limits() -> None:
    padding = " " * (MAX_CALL_SPAN + 1)
    assert _read("{ c.isValidSignature(h, abi.encodePacked(r, s, v)); }", 1) is not None
    assert _read(f"{{ c.isValidSignature(h,{padding}abi.encodePacked(r, s, v)); }}", 1) is None
    name = "s" * (MAX_EXPRESSION_CHARS + 1)
    short = "s" * 20
    for sig, expected in ((short, FixedSignature(65, REQUIRED)), (name, None)):
        source = f"{{\nrequire({sig}.length == 65);\nc.isValidSignature(h, {sig});\n}}"
        assert _read(source, 3) == expected
    wide = "abi.encodePacked(r, s, " + " " * MAX_EXPRESSION_CHARS + "v)"
    assert _read(f"{{ c.isValidSignature(h, {wide}); }}", 1) is None


def test_reader_stops_reading_functions_when_its_budget_is_used_up() -> None:
    """Many checks in one long function: each reads the function, so only the first few do."""
    checks = 20
    filler = "x = 1;\n" * 30_000
    source = (
        "{\nrequire(sig.length == 65);\n"
        + filler
        + "c.isValidSignature(h, sig);\n" * checks
        + "c.isValidSignature(h, abi.encodePacked(r, s, v));\n}"
    )
    assert (SCAN_FACTOR, SCAN_FIXED) == (8, 1_000_000)
    body = (0, len(source) - 1)
    reader = SignatureReader(source, lambda _start, _end: body)
    first = source.index("c.isValidSignature")
    step = len("c.isValidSignature(h, sig);\n")
    read = [
        reader.fixed(first + index * step, first + (index + 1) * step - 1)
        for index in range(checks)
    ]
    affordable = (SCAN_FACTOR * len(source) + SCAN_FIXED) // (6 * (body[1] - body[0]))
    assert 0 < affordable < checks
    assert read[:affordable] == [FixedSignature(65, REQUIRED)] * affordable
    assert read[affordable:] == [None] * (checks - affordable)
    # Nothing is left for a line that needs no function either.
    last = source.rindex("c.isValidSignature")
    assert reader.fixed(last, source.index("\n", last)) is None
    assert bracket_map(source).close_of(0) == len(source) - 1


def test_many_checks_in_one_long_function_are_scanned_in_time() -> None:
    body = "        require(sig.length == 65);\n" + (
        "        require(IERC1271(signer).isValidSignature(h, sig) == MAGIC);\n" * 400
    )
    filler = "        x = x + 1;\n" * 20_000
    source = _contract(
        "function act(address signer, bytes32 h, bytes memory sig) external {",
        body + filler,
        "}",
    )
    started = time.perf_counter()
    found = scan_solidity_source(source)
    assert time.perf_counter() - started < TIME_BUDGET_SECONDS
    assert len(found) == 400
    assert {str(f["signer_support"]) for f in found} <= {CONTRACT_FIXED_LENGTH, CONTRACT_ONLY}
    assert found[0]["signer_support"] == CONTRACT_FIXED_LENGTH


def test_unclosed_call_in_a_scanned_source_keeps_its_answer() -> None:
    source = _contract(
        "function act(address signer, bytes32 h, uint8 v, bytes32 r, bytes32 s) external {",
        "    require(SignatureChecker.isValidSignatureNow(signer, h, abi.encodePacked(r, s, v);",
        "}",
    )
    assert _supports(source) == [KEY_OR_CONTRACT]


def test_note_too_long_with_the_addition_is_the_addition_alone() -> None:
    limit = signer_support._MAX_NOTE_CHARS
    short = SignerAnswer(KEY_OR_CONTRACT, "Short.", "CODE_FIRST")
    changed = signer_support._fixed_answer(short, PACKED_NOTE)
    assert changed == SignerAnswer(CONTRACT_FIXED_LENGTH, f"Short. {PACKED_NOTE}", NOT_READ)
    fits = SignerAnswer(CONTRACT_ONLY, "x" * (limit - len(PACKED_NOTE) - 1))
    assert len(signer_support._fixed_answer(fits, PACKED_NOTE).note) == limit
    long = SignerAnswer(CONTRACT_ONLY, "x" * (limit - len(PACKED_NOTE)))
    assert signer_support._fixed_answer(long, PACKED_NOTE).note == PACKED_NOTE
    for how in HOW_VALUES:
        for length in FIXED_LENGTHS:
            text = signer_support._FIXED_TEXT[how].format(length=length)
            assert len(text) < limit // 2
            assert str(length) in text and TOO_SHORT in text


# --- The tracked sources ------------------------------------------------------------------------


def _tracked_sources() -> list[Path]:
    listed = subprocess.run(
        ["git", "ls-files", "*.sol"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    return [REPO_ROOT / name for name in listed]


def test_the_four_held_out_findings_and_no_other_tracked_finding_have_the_answer() -> None:
    fixed = []
    for path in _tracked_sources():
        for finding in scan_solidity_file(str(path)):
            if finding["signer_support"] == CONTRACT_FIXED_LENGTH:
                fixed.append((path.name, finding["line_number"], finding["matched_pattern"]))
    assert sorted(fixed) == [
        ("EIP1271Verifier.sol", 122, "SignatureChecker."),
        ("EIP1271Verifier.sol", 156, "SignatureChecker."),
        ("MetaTxLib.sol", 363, "isValidSignature"),
        ("MetaTxLib.sol", 367, "ecrecover"),
    ]


def test_held_out_files_are_read_as_they_are_written() -> None:
    (eas,) = HELDOUT.glob("eas-contracts/*/EIP1271Verifier.sol")
    (lens,) = HELDOUT.glob("lens-core/*/MetaTxLib.sol")
    assert "abi.encodePacked(signature.r, signature.s, signature.v)" in eas.read_text("utf-8")
    assert (
        "bytes memory concatenatedSig = abi.encodePacked(signature.r, signature.s, signature.v);"
        in lens.read_text("utf-8")
    )
    notes = {
        (path.name, f["line_number"]): str(f["signer_note"])
        for path in (eas, lens)
        for f in scan_solidity_file(str(path))
        if f["signer_support"] == CONTRACT_FIXED_LENGTH
    }
    assert notes[("EIP1271Verifier.sol", 122)] == f"{EITHER_NOTE} {PACKED_NOTE}"
    assert notes[("MetaTxLib.sol", 363)].endswith(PACKED_NOTE)
    assert notes[("MetaTxLib.sol", 367)].endswith(
        f"The ERC-1271 check in the same function (line 363) hands the contract signer 65 bytes, "
        f"{TOO_SHORT}."
    )
    for note in notes.values():
        assert len(note) <= signer_support._MAX_NOTE_CHARS


def test_prepared_source_is_what_the_reader_is_given() -> None:
    """A packing inside a comment or a string is not the signature handed on."""
    source = _contract(
        "function act(address signer, bytes32 h, bytes memory sig) external view {",
        "    // bytes memory sig = abi.encodePacked(r, s, v); require(sig.length == 65);",
        '    string memory note = "require(sig.length == 65);";',
        "    require(IERC1271(signer).isValidSignature(h, sig) == M); // abi.encodePacked(r, s, v)",
        "}",
    )
    assert "encodePacked" not in prepare_source_for_scan(source)
    assert _supports(source) == [CONTRACT_ONLY]


# --- The value, wherever a signer answer is listed ---------------------------------------------


def _finding(support: SignerSupport) -> CryptographicFinding:
    return CryptographicFinding(
        file_path="Verifier.sol",
        line_number=4,
        primitive_type=PrimitiveType.SIGNATURE_CHECKER,
        usage_category=UsageCategory.AUTH_SIGNER_CHECK,
        migration_difficulty=MigrationDifficulty.HIGH,
        matched_pattern="SignatureChecker.",
        sink_line="SignatureChecker.isValidSignatureNow(a, h, abi.encodePacked(r, s, v))",
        context_window="SignatureChecker.isValidSignatureNow(a, h, abi.encodePacked(r, s, v))",
        signer_support=support,
        signer_note=f"{EITHER_NOTE} {PACKED_NOTE}",
    )


def test_schema_has_the_value_and_a_finding_with_it_round_trips() -> None:
    assert SignerSupport.CONTRACT_FIXED_LENGTH.value == CONTRACT_FIXED_LENGTH
    assert [answer.value for answer in SignerSupport] == list(SUPPORT_VALUES)
    finding = _finding(SignerSupport.CONTRACT_FIXED_LENGTH)
    assert CryptographicFinding.model_validate_json(finding.model_dump_json()) == finding
    assert finding.signer_order is SignerOrder.NOT_READ


def test_the_answer_settles_high_and_says_why() -> None:
    answer = SignerSupport.CONTRACT_FIXED_LENGTH
    assert SETTLED_DIFFICULTY[answer] is MigrationDifficulty.HIGH
    assert settled_difficulty(answer) is MigrationDifficulty.HIGH
    assert SETTLED_DIFFICULTY_REASONS[answer] == (
        "A contract signer is asked, but it is handed a signature of fixed length, 64 or 65 "
        "bytes, which is too short for a post-quantum signature. This code has to change to "
        "pass on a signature of any length."
    )


def test_report_and_guidance_have_words_for_the_answer() -> None:
    answer = SignerSupport.CONTRACT_FIXED_LENGTH
    assert SIGNER_SUPPORT_TEXT[answer] == "a contract signer, handed a signature of 64 or 65 bytes"
    assert SIGNER_PHRASES[answer] == (
        "a contract is asked through ERC-1271, but it is handed a signature of 64 or 65 bytes"
    )
    assert set(SIGNER_SUPPORT_TEXT) == set(SIGNER_PHRASES) == set(SignerSupport)


def test_guidance_for_the_answer_is_written_from_its_own_note() -> None:
    finding = _finding(SignerSupport.CONTRACT_FIXED_LENGTH)
    notes = notes_for_finding(
        finding.primitive_type, finding.usage_category, finding.signer_support
    )
    ids = [note.note_id for note in notes]
    assert "note-signer-contract-fixed-length" in ids
    assert "note-signer-key-or-contract" not in ids
    prompt = build_guidance_prompt(finding, notes)
    assert SIGNER_PHRASES[finding.signer_support] in prompt
    assert "[note-signer-contract-fixed-length]" in prompt
    assert SETTLED_DIFFICULTY_REASONS[finding.signer_support] in prompt
    assert "Yes. This code has to change." in prompt
    other = notes_for_finding(
        finding.primitive_type, finding.usage_category, SignerSupport.KEY_OR_CONTRACT
    )
    assert "note-signer-contract-fixed-length" not in [note.note_id for note in other]


def test_guidance_that_says_the_code_need_not_change_is_against_the_answer() -> None:
    settled = settled_difficulty(SignerSupport.CONTRACT_FIXED_LENGTH)
    assert against_the_scanner("This code does not have to change. Signers move on.", settled)
    assert not against_the_scanner(
        "This code has to change: take the signature as bytes and pass it on whole.", settled
    )


def test_the_note_for_the_answer_is_sourced_and_gives_the_length_it_rests_on() -> None:
    (note,) = [
        note
        for note in load_reference_notes()
        if note.signer_support is SignerSupport.CONTRACT_FIXED_LENGTH
    ]
    assert note.note_id == "note-signer-contract-fixed-length"
    assert note.primitive is None and note.usage_category is None
    assert "An ML-DSA-44 signature is 2,420 bytes (FIPS 204)" in note.text
    assert "ERC-1271 takes the signature as bytes of any length" in note.text
    assert note.sources == [
        "https://eips.ethereum.org/EIPS/eip-1271",
        "https://csrc.nist.gov/pubs/fips/204/final",
        "https://www.rfc-editor.org/rfc/rfc9881.html",
    ]
    assert note.checked_on == "2026-12-23"


# --- The survey's reading of a contract ---------------------------------------------------------


def _surveyed(*answers: str) -> SurveyedContract:
    return SurveyedContract.model_validate(
        {
            "address": "0x" + "aa" * 20,
            "role": "contract",
            "name": "Token",
            "match": "exact_match",
            "sources_published": 1,
            "sources_scanned": 1,
            "sources_digest": "0" * 64,
            "entry_points_found": True,
            "sinks": [
                {
                    "source": "src/T.sol",
                    "line": line,
                    "pattern": "SignatureChecker.",
                    "signer_support": answer,
                    "note": "",
                }
                for line, answer in enumerate(answers, start=1)
            ],
        }
    )


def test_survey_does_not_count_the_answer_as_a_contract_signer_accepted() -> None:
    assert SignerSupport.CONTRACT_FIXED_LENGTH in UNSETTLED
    assert verdict_of([_surveyed("CONTRACT_FIXED_LENGTH")], []) is Verdict.UNDETERMINED
    assert verdict_of([_surveyed("CONTRACT_FIXED_LENGTH", "KEY_OR_CONTRACT")], []) is (
        Verdict.UNDETERMINED
    )
    assert verdict_of([_surveyed("KEY_OR_CONTRACT")], []) is Verdict.CONTRACT_SIGNERS_ACCEPTED
    beside_key = [_surveyed("CONTRACT_FIXED_LENGTH", "KEY_ONLY")]
    assert verdict_of(beside_key, []) is Verdict.KEY_ONLY_PATH
    assert key_only_scope(beside_key, []) is KeyOnlyScope.SOME_CHECKS


def test_summary_stored_before_the_answer_existed_counts_none_of_it() -> None:
    assert ANSWERS_ADDED_LATER == (SignerSupport.CONTRACT_FIXED_LENGTH,)
    counts = {answer.value: 1 for answer in SignerSupport}
    older = {key: value for key, value in counts.items() if key != CONTRACT_FIXED_LENGTH}

    def summary(answers: dict[str, int]) -> SurveySummary:
        return SurveySummary.model_validate(
            {
                "addresses": 1,
                "statuses": {},
                "verdicts": {},
                "sinks": sum(answers.values()),
                "signer_answers": answers,
            }
        )

    assert summary(older).signer_answers[SignerSupport.CONTRACT_FIXED_LENGTH] == 0
    assert summary(counts).signer_answers[SignerSupport.CONTRACT_FIXED_LENGTH] == 1
    assert list(summary(counts).signer_answers) == list(SignerSupport)
    # Only the answer added later is filled in: any other that is left out stays left out.
    without_key = {key: value for key, value in older.items() if key != "KEY_ONLY"}
    assert SignerSupport.KEY_ONLY not in summary(without_key).signer_answers
    again = SurveySummary.model_validate_json(summary(older).model_dump_json())
    assert again == summary(older)


def test_stored_surveys_were_not_rewritten_for_the_answer() -> None:
    for path in sorted((REPO_ROOT / "evals" / "survey").rglob("results.json")):
        stored = json.loads(path.read_text(encoding="utf-8"))
        assert CONTRACT_FIXED_LENGTH not in stored["summary"]["signer_answers"], path


# --- The site -------------------------------------------------------------------------------------


def test_browser_bundle_holds_the_step_and_the_page_gets_the_answer() -> None:
    bundle = build_bundle()
    assert "scanner/signature_length.py" in bundle.files
    stored = json.loads(
        (REPO_ROOT / "website" / "data" / "scanner_bundle.json").read_text(encoding="utf-8")
    )
    assert stored["files"]["scanner/signature_length.py"] == (
        REPO_ROOT / "src" / "scanner" / "signature_length.py"
    ).read_text(encoding="utf-8")
    scanned = json.loads(scan_to_json(_checker("abi.encodePacked(r, s, v)")))
    assert [f["signer_support"] for f in scanned["findings"]] == [CONTRACT_FIXED_LENGTH]


def test_pages_have_words_for_the_answer() -> None:
    website = REPO_ROOT / "website"
    auditor = (website / "auditor.js").read_text(encoding="utf-8")
    survey = (website / "survey.js").read_text(encoding="utf-8")
    page = (website / "auditor.html").read_text(encoding="utf-8")
    assert '  CONTRACT_FIXED_LENGTH: "Contract, 65 bytes at most",\n' in auditor
    assert '  CONTRACT_FIXED_LENGTH: "contract, 65 bytes at most",\n' in survey
    assert "<li><strong>Contract, 65 bytes at most</strong>: a contract signer is asked, but" in (
        page
    )
    for answer in SignerSupport:
        assert f"  {answer.value}: " in auditor, answer
        assert f"  {answer.value}: " in survey, answer


def test_readme_names_the_answer_and_what_the_step_cannot_see() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "| `CONTRACT_FIXED_LENGTH` | A contract signer is asked, but the code hands it" in readme
    assert "- **A fixed signature length is read from three shapes only.**" in readme
    assert "values under any other names are not seen" in readme
    assert "so 64 labels are a check made beforehand and 4 are not" in readme


def test_step_is_part_of_the_scanner_and_imports_no_model_code() -> None:
    text = Path(signature_length.__file__).read_text(encoding="utf-8")
    imports = [line for line in text.splitlines() if line.startswith(("import ", "from "))]
    assert imports == [
        "from __future__ import annotations",
        "import re",
        "from collections.abc import Callable",
        "from dataclasses import dataclass",
        "from scanner.brackets import BracketMap, bracket_map",
        "from scanner.functions import IDENTIFIER",
        "from scanner.limits import MAX_CALL_SPAN, MAX_EXPRESSION_CHARS",
    ]
