"""Tests for the signer answer: which signers each signature check can accept."""

from __future__ import annotations

import ast
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from corpus.index import IndexedFinding
from llm.classifier import (
    ClassificationPayload,
    map_matched_pattern_to_primitive,
    merge_sink_with_classification,
    parse_classification_payload,
)
from llm.investigation import unclassified_finding
from pipeline.audit import build_scan_only_report, run_source_audit, sink_to_scan_only_finding
from pipeline.report_markdown import SIGNER_SUPPORT_TEXT, render_markdown_report
from scanner import signer_support
from scanner.brackets import bracket_map
from scanner.lexer import prepare_source_for_scan
from scanner.limits import MAX_NOTE_NAME_CHARS
from scanner.signer_support import (
    ASKED,
    CALLEE,
    CALLEE_DECIDES,
    CALLERS_UNKNOWN,
    CONTRACT,
    CONTRACT_FIXED_LENGTH,
    CONTRACT_ONLY,
    EITHER,
    KEY,
    KEY_ONLY,
    KEY_OR_CONTRACT,
    LABEL_KINDS,
    NO_ACCOUNT,
    NOT_APPLICABLE,
    NOT_ASSESSED,
    SUPPORT_VALUES,
    SignerAnswer,
    assess_signer_support,
    line_kind,
)
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source, scanner_patterns
from scanner.web import scan_to_json
from schemas.audit_schema import (
    MAX_KEY_CHECK_NOTE_CHARS,
    MAX_SIGNER_NOTE_CHARS,
    AuditReport,
    CryptographicFinding,
    ExpectedSigner,
    PrimitiveType,
    SignatureForm,
    SignerOrder,
    SignerSupport,
    signer_fields,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN = REPO_ROOT / "evals" / "golden_dataset"
LABELS_PATH = REPO_ROOT / "evals" / "signer_support_labels.json"
TIME_BUDGET_SECONDS = 5.0

RECOVER = "require(ecrecover(h, v, r, s) == owner);"
ASK = "require(IERC1271(owner).isValidSignature(h, sig) == MAGIC);"


def _answers(source: str) -> list[tuple[int, str, str]]:
    """``(line, pattern, support)`` of each finding of ``source``."""
    return [
        (
            int(finding["line_number"]),
            str(finding["matched_pattern"]),
            str(finding["signer_support"]),
        )
        for finding in scan_solidity_source(source)
    ]


def _supports(source: str) -> list[str]:
    return [support for _line, _pattern, support in _answers(source)]


def _notes(source: str) -> list[str]:
    return [str(finding["signer_note"]) for finding in scan_solidity_source(source)]


def _contract(*members: str) -> str:
    return "contract C {\n" + "".join(f"    {member}\n" for member in members) + "}\n"


# --- Each value on a minimal source --------------------------------------------------------------


def test_key_recovery_in_an_external_function_is_key_only() -> None:
    source = _contract(f"function permit(bytes32 h) external {{ {RECOVER} }}")
    assert _supports(source) == [KEY_ONLY]
    assert _notes(source) == [
        "Recovers the signer of a secp256k1 signature. Function permit reaches this line and "
        "no ERC-1271 check: a contract account cannot be the signer this line recovers."
    ]


def test_erc1271_check_in_an_external_function_is_contract_only() -> None:
    source = _contract(f"function act(bytes32 h, bytes memory sig) external {{ {ASK} }}")
    assert _supports(source) == [CONTRACT_ONLY]
    assert _notes(source) == [
        "Asks the signer contract through ERC-1271. Function act reaches this line and "
        "no key recovery: only a contract signer can pass this line."
    ]


def test_function_that_holds_both_checks_is_key_or_contract() -> None:
    source = _contract(
        "function verify(bytes32 h, bytes memory sig) public {",
        "    if (owner.code.length == 0) {",
        f"        {RECOVER}",
        "    } else {",
        f"        {ASK}",
        "    }",
        "}",
    )
    assert _answers(source) == [
        (4, "ecrecover", KEY_OR_CONTRACT),
        (6, "isValidSignature", KEY_OR_CONTRACT),
    ]
    order = (
        " Function verify tests an account's code before the key recovery and the ERC-1271 check."
    )
    assert _notes(source) == [
        "Recovers the signer of a secp256k1 signature. Function verify also holds an "
        "ERC-1271 check (line 6)." + order,
        "Asks the signer contract through ERC-1271. Function verify also holds a key "
        "recovery (line 4)." + order,
    ]


@pytest.mark.parametrize(
    "call",
    [
        "SignatureChecker.isValidSignatureNow(owner, h, sig)",
        "SignatureCheckerLib.isValidSignatureNowCalldata(owner, h, sig)",
        "permit2.permitTransferFrom(permit, details, owner, sig)",
    ],
)
def test_call_that_accepts_either_is_key_or_contract(call: str) -> None:
    source = _contract(f"function act(bytes32 h, bytes calldata sig) external {{ {call}; }}")
    assert _supports(source) == [KEY_OR_CONTRACT]
    assert _notes(source) == [
        "The called code accepts a secp256k1 signature from a key holder, or asks a "
        "contract signer through ERC-1271."
    ]


def test_library_scanned_on_its_own_has_unknown_callers() -> None:
    source = (
        "library ECDSA {\n"
        "    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal pure "
        "returns (address) {\n"
        "        return ecrecover(h, v, r, s);\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == [CALLERS_UNKNOWN]
    assert _notes(source) == [
        "Recovers the signer of a secp256k1 signature in library function recover. No external "
        "or public function of a contract in this file reaches it, so what its callers accept "
        "is not known."
    ]


@pytest.mark.parametrize(
    "call",
    [
        "token.permit(owner, spender, value, deadline, v, r, s)",
        "nft.permit(spender, id, d, v, r, s)",
    ],
)
def test_permit_that_passes_v_r_s_is_decided_by_the_callee(call: str) -> None:
    source = _contract(f"function act() external {{ {call}; }}")
    assert _supports(source) == [CALLEE_DECIDES]
    assert "65-byte" in _notes(source)[0]


@pytest.mark.parametrize(
    "call",
    [
        "P256.verify(h, r, s, qx, qy)",
        "RSA.pkcs1Sha256(data, sig, e, n)",
        "address(0x05).staticcall(input)",
        "address(0x08).staticcall(input)",
        "address(0x0b).staticcall(input)",
        "address(0x100).staticcall(input)",
        "WebAuthn.verify(challenge, true, auth, x, y)",
    ],
)
def test_check_against_given_key_material_is_not_applicable(call: str) -> None:
    source = _contract(f"function act(bytes memory input) external {{ {call}; }}")
    assert _supports(source) == [NOT_APPLICABLE]
    assert _notes(source) == [
        "Works on a key, a proof or a number passed to it. No account is recovered or asked."
    ]


def test_key_recovery_outside_every_function_is_not_assessed() -> None:
    source = _contract("address signer = ecrecover(h, v, r, s);", "function f() external {}")
    assert _supports(source) == [NOT_ASSESSED]
    assert _notes(source) == ["The function this line belongs to could not be determined."]


# --- Calls between functions ---------------------------------------------------------------------


def test_entry_point_that_calls_a_helper_is_named_in_the_answer() -> None:
    source = _contract(
        f"function _check(bytes32 h) internal view {{ {RECOVER} }}",
        "function claim(bytes32 h) external { _check(h); }",
    )
    assert _supports(source) == [KEY_ONLY]
    assert "Function claim reaches this line" in _notes(source)[0]


def test_helper_reached_through_two_calls_is_followed() -> None:
    source = _contract(
        f"function _recover(bytes32 h) private view {{ {RECOVER} }}",
        "function _validate(bytes32 h) internal view { _recover(h); }",
        "function execute(bytes32 h) public { _validate(h); }",
    )
    assert _supports(source) == [KEY_ONLY]
    assert "Function execute reaches this line" in _notes(source)[0]


def test_helper_called_from_two_entry_points_names_the_one_without_a_contract_check() -> None:
    source = _contract(
        f"function _recover(bytes32 h) internal view {{ {RECOVER} }}",
        f"function _ask(bytes32 h, bytes memory sig) internal view {{ {ASK} }}",
        "function both(bytes32 h, bytes memory sig) external { _recover(h); _ask(h, sig); }",
        "function keyOnly(bytes32 h) external { _recover(h); }",
    )
    assert _answers(source) == [
        (2, "ecrecover", KEY_ONLY),
        (3, "isValidSignature", KEY_OR_CONTRACT),
    ]
    key_note, contract_note = _notes(source)
    assert "Function keyOnly reaches this line and no ERC-1271 check" in key_note
    assert contract_note == (
        "Asks the signer contract through ERC-1271. Every external or public function in "
        "this file that reaches this line also reaches a key recovery."
    )


def test_helper_whose_every_caller_also_asks_a_contract_is_key_or_contract() -> None:
    source = _contract(
        f"function _recover(bytes32 h) internal view {{ {RECOVER} }}",
        f"function _ask(bytes32 h, bytes memory sig) internal view {{ {ASK} }}",
        "function one(bytes32 h, bytes memory sig) external { _recover(h); _ask(h, sig); }",
        "function two(bytes32 h, bytes memory sig) external { _ask(h, sig); _recover(h); }",
    )
    assert _supports(source) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]
    assert _notes(source)[0] == (
        "Recovers the signer of a secp256k1 signature. Every external or public function in "
        "this file that reaches this line also reaches an ERC-1271 check."
    )


def test_function_that_calls_a_helper_holding_the_other_check_is_key_or_contract() -> None:
    source = _contract(
        f"function _ask(bytes32 h, bytes memory sig) internal view {{ {ASK} }}",
        "function verify(bytes32 h, bytes memory sig) internal view {",
        "    if (owner.code.length > 0) { _ask(h, sig); return; }",
        f"    {RECOVER}",
        "}",
    )
    assert _answers(source) == [
        (2, "isValidSignature", CALLERS_UNKNOWN),
        (5, "ecrecover", KEY_OR_CONTRACT),
    ]
    assert _notes(source)[1] == (
        "Recovers the signer of a secp256k1 signature. Function verify also reaches an "
        "ERC-1271 check (line 2). Function verify tests an account's code before the key "
        "recovery and the ERC-1271 check."
    )


def test_internal_function_that_nothing_calls_has_unknown_callers() -> None:
    source = _contract(
        f"function _validateSignature(bytes32 h) internal view {{ {RECOVER} }}",
        "function other() external {}",
    )
    assert _supports(source) == [CALLERS_UNKNOWN]
    assert " in function _validateSignature. " in _notes(source)[0]


@pytest.mark.parametrize(
    "header",
    ["external onlySigned(h, v, r, s)", "external onlySigned", "onlySigned(h) public virtual"],
)
def test_modifier_that_holds_the_check_is_reached_from_the_function_that_names_it(
    header: str,
) -> None:
    source = _contract(
        f"modifier onlySigned(bytes32 h) {{ {RECOVER} _; }}",
        f"function act(bytes32 h) {header} {{ done = true; }}",
    )
    assert _supports(source) == [KEY_ONLY]
    assert "Function act reaches this line" in _notes(source)[0]


def test_modifier_that_no_function_names_has_unknown_callers() -> None:
    source = _contract(
        f"modifier onlySigned(bytes32 h) {{ {RECOVER} _; }}",
        "function act(bytes32 h) external { done = true; }",
    )
    assert _supports(source) == [CALLERS_UNKNOWN]
    assert " in modifier onlySigned. " in _notes(source)[0]


def test_name_in_a_header_reaches_a_modifier_and_not_a_function_of_that_name() -> None:
    source = _contract(
        f"function signer(bytes32 h) internal view returns (address) {{ {RECOVER} }}",
        "function act() external returns (address signer) { signer = msg.sender; }",
    )
    assert _supports(source) == [CALLERS_UNKNOWN]


def test_library_and_the_contract_that_uses_it_in_one_file_are_followed() -> None:
    source = (
        "library ECDSA {\n"
        "    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal pure "
        "returns (address) {\n"
        "        return ecrecover(h, v, r, s);\n"
        "    }\n"
        "}\n"
        "contract Token {\n"
        "    function permit(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {\n"
        "        require(ECDSA.recover(h, v, r, s) == owner);\n"
        "    }\n"
        "}\n"
    )
    assert _answers(source) == [(3, "ecrecover", KEY_ONLY), (8, "ECDSA.", KEY_ONLY)]
    assert all("Function permit reaches this line" in note for note in _notes(source))


def test_file_level_function_is_reached_from_a_contract() -> None:
    free = f"function recoverFree(bytes32 h) view returns (bool) {{ {RECOVER} }}\n"
    assert _supports(free) == [CALLERS_UNKNOWN]
    assert " in file-level function recoverFree. " in _notes(free)[0]
    used = free + _contract("function act(bytes32 h) external { recoverFree(h); }")
    assert _supports(used) == [KEY_ONLY]


@pytest.mark.parametrize(
    "call",
    ["check(h)", "check (h)", "this.check(h)", "super.check(h)", "C.check(h)", "C . check(h)"],
)
def test_call_to_a_function_of_the_contract_is_followed(call: str) -> None:
    source = _contract(
        f"function check(bytes32 h) internal view {{ {RECOVER} }}",
        f"function act(bytes32 h) external {{ {call}; }}",
    )
    assert _supports(source) == [KEY_ONLY]


@pytest.mark.parametrize(
    "call",
    [
        "token.check(h)",
        "IToken(token).check(h)",
        "tokens[0].check(h)",
        "Other.check(h)",
        "a.b.check(h)",
    ],
)
def test_call_on_something_else_is_not_followed_into_a_contract(call: str) -> None:
    """That is how a call to another contract is written."""
    source = _contract(
        f"function check(bytes32 h) public view {{ {ASK} }}",
        f"function act(bytes32 h) external {{ {call}; {RECOVER} }}",
    )
    assert _answers(source) == [
        (2, "isValidSignature", CONTRACT_ONLY),
        (3, "ecrecover", KEY_ONLY),
    ]


@pytest.mark.parametrize("call", ["h.check()", "wrap(h).check()", "Checks.check(h)"])
def test_call_on_something_else_is_followed_into_a_library(call: str) -> None:
    """``using Checks for bytes32`` attaches the function to a value."""
    source = (
        f"library Checks {{\n    function check(bytes32 h) internal view {{ {RECOVER} }}\n}}\n"
        + _contract(f"function act(bytes32 h) external {{ {call}; }}")
    )
    assert _supports(source) == [KEY_ONLY]


def test_call_on_something_else_is_followed_into_a_file_level_function() -> None:
    source = f"function check(bytes32 h) view {{ {RECOVER} }}\n" + _contract(
        "function act(bytes32 h) external { h.check(); }"
    )
    assert _supports(source) == [KEY_ONLY]


def test_call_without_a_receiver_in_a_contract_does_not_reach_a_library() -> None:
    source = (
        f"library Checks {{\n    function check(bytes32 h) internal view {{ {RECOVER} }}\n}}\n"
        + _contract("function act(bytes32 h) external { check(h); }")
    )
    assert _supports(source) == [CALLERS_UNKNOWN]


def test_call_without_a_receiver_in_a_library_reaches_that_library_only() -> None:
    source = (
        "library One {\n"
        f"    function inner(bytes32 h) internal view {{ {RECOVER} }}\n"
        "    function outer(bytes32 h) internal view { inner(h); }\n"
        "}\n"
        "library Two {\n"
        f"    function inner(bytes32 h, bytes memory sig) internal view {{ {ASK} }}\n"
        "}\n" + _contract("function act(bytes32 h) external { One.outer(h); }")
    )
    assert _answers(source) == [
        (2, "ecrecover", KEY_ONLY),
        (6, "isValidSignature", CALLERS_UNKNOWN),
    ]


def test_call_on_a_named_library_reaches_that_library_only() -> None:
    source = (
        f"library One {{\n    function check(bytes32 h) internal view {{ {RECOVER} }}\n}}\n"
        "library Two {\n"
        f"    function check(bytes32 h, bytes memory sig) internal view {{ {ASK} }}\n"
        "}\n" + _contract("function act(bytes32 h) external { One.check(h); }")
    )
    assert _answers(source) == [
        (2, "ecrecover", KEY_ONLY),
        (5, "isValidSignature", CALLERS_UNKNOWN),
    ]


def test_call_does_not_reach_a_modifier_of_the_same_name() -> None:
    source = _contract(
        f"modifier check(bytes32 h) {{ {RECOVER} _; }}",
        "function act(bytes32 h) external { check(h); }",
    )
    assert _supports(source) == [CALLERS_UNKNOWN]


@pytest.mark.parametrize("mention", ["check.selector", "checker(h)", "_check(h)", "check"])
def test_name_that_is_not_called_is_not_a_call(mention: str) -> None:
    source = _contract(
        f"function check(bytes32 h) internal view {{ {RECOVER} }}",
        f"function act(bytes32 h) external {{ x = {mention}; }}",
    )
    assert _supports(source) == [CALLERS_UNKNOWN]


# --- Overloads: a call reaches the function with its number of arguments ------------------------


def _overloads(call: str) -> str:
    """Two overloads of ``check``, one per kind of check, and one call from an entry point."""
    return _contract(
        f"function check(bytes32 h) internal view {{ {RECOVER} }}",
        f"function check(bytes32 h, bytes memory sig) internal view {{ {ASK} }}",
        f"function act(bytes32 h, bytes memory sig) external {{ {call}; }}",
    )


@pytest.mark.parametrize(
    "call",
    [
        "check(h)",
        "check( h )",
        "check(\n            h\n        )",
        "check(keccak256(abi.encode(h, h)))",
        "check((h))",
        "check([h, h][0])",
        "this.check(h)",
        "super.check(h)",
        "C.check(h)",
    ],
)
def test_call_with_one_argument_reaches_only_the_overload_with_one_parameter(call: str) -> None:
    assert _supports(_overloads(call)) == [KEY_ONLY, CALLERS_UNKNOWN]


@pytest.mark.parametrize(
    "call",
    [
        "check(h, sig)",
        "check(h,sig)",
        "check(h, abi.encode(h, h, h))",
        "check((h), (sig))",
        "check(h, new bytes(0))",
        "this.check(h, sig)",
        "C.check(h, sig)",
    ],
)
def test_call_with_two_arguments_reaches_only_the_overload_with_two_parameters(call: str) -> None:
    assert _supports(_overloads(call)) == [CALLERS_UNKNOWN, CONTRACT_ONLY]


@pytest.mark.parametrize("call", ["check()", "check( )", "check(h, sig, h)", "C.check()"])
def test_call_whose_argument_count_fits_no_overload_reaches_none(call: str) -> None:
    assert _supports(_overloads(call)) == [CALLERS_UNKNOWN, CALLERS_UNKNOWN]


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("check({h: h})", [KEY_ONLY, CALLERS_UNKNOWN]),
        ("check( { h: h } )", [KEY_ONLY, CALLERS_UNKNOWN]),
        ("check({h: keccak256(abi.encode(h, h))})", [KEY_ONLY, CALLERS_UNKNOWN]),
        ("check({h: h, sig: sig})", [CALLERS_UNKNOWN, CONTRACT_ONLY]),
        ("check({sig: abi.encode(h, h), h: h})", [CALLERS_UNKNOWN, CONTRACT_ONLY]),
        ("check({})", [CALLERS_UNKNOWN, CALLERS_UNKNOWN]),
        ("check({h: h, sig: sig, more: h})", [CALLERS_UNKNOWN, CALLERS_UNKNOWN]),
    ],
)
def test_call_that_names_its_arguments_is_counted_by_its_names(
    call: str, expected: list[str]
) -> None:
    assert _supports(_overloads(call)) == expected


@pytest.mark.parametrize("call", ["check({h: h} more)", "check({h: h, sig: sig} [0])"])
def test_call_whose_arguments_cannot_be_counted_reaches_every_overload(call: str) -> None:
    assert _supports(_overloads(call)) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("this.check{gas: 1}(h)", [KEY_ONLY, CALLERS_UNKNOWN]),
        ("this.check{gas: gasleft() - 1, value: 0}(h, sig)", [CALLERS_UNKNOWN, CONTRACT_ONLY]),
        ("this . check { gas: 1 } (h)", [KEY_ONLY, CALLERS_UNKNOWN]),
        ("this.check{gas: 1}()", [CALLERS_UNKNOWN, CALLERS_UNKNOWN]),
    ],
)
def test_call_options_on_a_call_to_the_contract_itself_are_stepped_over(
    call: str, expected: list[str]
) -> None:
    assert _supports(_overloads(call)) == expected


@pytest.mark.parametrize(
    "call", ["check{gas: 1}(h)", "C.check{gas: 1}(h)", "super.check{gas: 1}(h)"]
)
def test_call_options_on_any_other_call_are_not_followed(call: str) -> None:
    """Options are written only on a call to a contract, which is not read into."""
    assert _supports(_overloads(call)) == [CALLERS_UNKNOWN, CALLERS_UNKNOWN]


def test_both_overloads_called_are_both_reached() -> None:
    assert _supports(_overloads("check(h); check(h, sig)")) == [KEY_OR_CONTRACT] * 2


def test_function_without_parameters_is_reached_by_a_call_without_arguments() -> None:
    source = _contract(
        f"function check() internal view {{ {RECOVER} }}",
        f"function check(bytes32 h) internal view {{ {ASK} }}",
        "function act() external { check(); }",
    )
    assert _supports(source) == [KEY_ONLY, CALLERS_UNKNOWN]


LIBRARY_OVERLOADS = (
    "library L {\n"
    f"    function ok(address owner, bytes32 h) internal view {{ {RECOVER} }}\n"
    f"    function ok(address owner, bytes32 h, bytes memory sig) internal view {{ {ASK} }}\n"
    "}\n"
)


def _with_library(call: str) -> str:
    return LIBRARY_OVERLOADS + _contract(
        "using L for address;",
        f"function act(address a, bytes32 h, bytes memory sig) external {{ {call}; }}",
    )


def test_call_on_a_value_also_reaches_the_library_function_with_one_more_parameter() -> None:
    assert _supports(_with_library("a.ok(h)")) == [KEY_ONLY, CALLERS_UNKNOWN]
    assert _supports(_with_library("owners[0].ok(h)")) == [KEY_ONLY, CALLERS_UNKNOWN]


def test_call_on_a_value_reaches_both_the_same_count_and_one_more() -> None:
    """``a.ok(a, h)`` may be an alias of the library called with every argument written out."""
    assert _supports(_with_library("a.ok(a, h)")) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]
    assert _supports(_with_library("a.ok(h, sig)")) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]


def test_call_on_a_value_that_names_its_arguments_is_counted_by_its_names() -> None:
    assert _supports(_with_library("a.ok({h: h})")) == [KEY_ONLY, CALLERS_UNKNOWN]
    assert _supports(_with_library("a.ok({h: h, sig: sig})")) == [KEY_OR_CONTRACT] * 2


def test_call_on_a_value_whose_arguments_cannot_be_counted_reaches_every_overload() -> None:
    assert _supports(_with_library("a.ok({h: h} more)")) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]


def test_call_options_on_a_value_are_a_call_to_another_contract() -> None:
    assert _supports(_with_library("a.ok(h)")) == [KEY_ONLY, CALLERS_UNKNOWN]
    assert _supports(_with_library("a.ok{value: 1}(h)")) == [CALLERS_UNKNOWN, CALLERS_UNKNOWN]


def test_call_on_a_value_with_too_many_or_too_few_arguments_reaches_none() -> None:
    assert _supports(_with_library("a.ok()")) == [CALLERS_UNKNOWN, CALLERS_UNKNOWN]
    assert _supports(_with_library("a.ok(a, h, sig, h)")) == [CALLERS_UNKNOWN, CALLERS_UNKNOWN]


def test_call_on_the_library_by_name_passes_every_argument_itself() -> None:
    assert _supports(_with_library("L.ok(a, h)")) == [KEY_ONLY, CALLERS_UNKNOWN]
    assert _supports(_with_library("L.ok(a, h, sig)")) == [CALLERS_UNKNOWN, CONTRACT_ONLY]
    assert _supports(_with_library("L.ok(h)")) == [CALLERS_UNKNOWN, CALLERS_UNKNOWN]


def test_call_inside_a_library_reaches_the_overload_of_its_count() -> None:
    source = (
        "library L {\n"
        f"    function ok(bytes32 h) internal view {{ {RECOVER} }}\n"
        f"    function ok(bytes32 h, bytes memory sig) internal view {{ {ASK} }}\n"
        "    function both(bytes32 h) internal view { ok(h); }\n"
        "}\n"
    ) + _contract("function act(bytes32 h) external { L.both(h); }")
    assert _supports(source) == [KEY_ONLY, CALLERS_UNKNOWN]


def test_modifier_is_reached_whatever_arguments_it_is_given() -> None:
    source = _contract(
        f"modifier signed(bytes32 h, uint256 nonce) {{ {RECOVER} _; }}",
        "function act(bytes32 h) external signed(h, 1) {}",
        "function other(bytes32 h) external signed {}",
    )
    assert _supports(source) == [KEY_ONLY]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("f()", 0),
        ("f( )", 0),
        ("f(\n)", 0),
        ("f(a)", 1),
        ("f( a )", 1),
        ("f(g())", 1),
        ("f(a, b)", 2),
        ("f(g(a, b), h(c, d, e))", 2),
        ("f([a, b], (c, d), {e: 1})", 3),
        ("f(a,)", 2),
        ("f({a: 1})", 1),
        ("f( {a: 1, b: 2} )", 2),
        ("f({a: g(1, 2), b: [1, 2], c: 3})", 3),
        ("f({})", 0),
        ("f({ })", 0),
        ("f({a: 1}, b)", 2),
        ("f({a: 1} + b)", signer_support.ANY_COUNT),
        ("f({a: 1, b: 2}{c: 3})", signer_support.ANY_COUNT),
        ("f(" + "{" * 5_000 + "}" * 5_000 + ")", 1),
        ("f(a", signer_support.ANY_COUNT),
        ("f((a)", signer_support.ANY_COUNT),
    ],
)
def test_argument_count(text: str, expected: int) -> None:
    count = signer_support._argument_count(text, bracket_map(text), text.index("("))
    assert count == expected


def test_either_kind_call_and_forwarded_permit_keep_their_answers_in_a_file_on_its_own() -> None:
    """A file has no known entry points for a library, so these are not asked about reach."""
    source = (
        "library Helper {\n"
        "    function check(address a, bytes32 h, bytes memory sig) internal view {\n"
        "        SignatureChecker.isValidSignatureNow(a, h, sig);\n"
        "    }\n"
        "    function pull(IERC20Permit t, address o, uint8 v, bytes32 r, bytes32 s) internal {\n"
        "        t.permit(o, address(this), 1, 2, v, r, s);\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == [KEY_OR_CONTRACT, CALLEE_DECIDES]


def test_function_holding_both_kinds_keeps_its_answer_in_a_file_on_its_own() -> None:
    source = (
        "library Checker {\n"
        "    function ok(address owner, bytes32 h, bytes memory sig) internal view {\n"
        f"        {RECOVER}\n"
        f"        {ASK}\n"
        "    }\n"
        "}\n"
    )
    assert _supports(source) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]


def test_functions_that_call_each_other_do_not_loop() -> None:
    source = _contract(
        f"function a(bytes32 h) internal view {{ b(h); {RECOVER} }}",
        "function b(bytes32 h) internal view { a(h); b(h); }",
        "function go(bytes32 h) external { b(h); }",
    )
    assert _supports(source) == [KEY_ONLY]


def test_call_that_accepts_either_is_not_the_contract_half_of_a_key_recovery() -> None:
    source = _contract(
        "function fill(bytes32 h, bytes calldata sig) external {",
        "    require(SignatureChecker.isValidSignatureNow(maker, h, sig));",
        "    require(ECDSA.recover(h, sig) == oracle);",
        "}",
    )
    assert _answers(source) == [
        (3, "SignatureChecker.", KEY_OR_CONTRACT),
        (4, "ECDSA.", KEY_ONLY),
    ]


@pytest.mark.parametrize(
    ("header", "described"),
    [
        ("constructor(bytes32 h)", "The constructor"),
        ("fallback() external", "The fallback function"),
        ("receive() external payable", "The receive function"),
        ("function() external", "The fallback function"),
    ],
)
def test_special_function_is_an_entry_point_and_is_named_in_words(
    header: str, described: str
) -> None:
    source = _contract(f"{header} {{ {RECOVER} }}")
    assert _supports(source) == [KEY_ONLY]
    assert f"{described} reaches this line" in _notes(source)[0]


def test_function_without_a_visibility_keyword_is_public_as_before_solidity_0_5() -> None:
    source = _contract(f"function verify(bytes32 h) returns (bool) {{ {RECOVER} }}")
    assert _supports(source) == [KEY_ONLY]


@pytest.mark.parametrize("container", ["library L", "interface I"])
def test_public_function_outside_a_contract_is_not_an_entry_point(container: str) -> None:
    source = f"{container} {{\n    function verify(bytes32 h) public {{ {RECOVER} }}\n}}\n"
    assert _supports(source) == [CALLERS_UNKNOWN]


def test_public_function_of_an_abstract_contract_is_an_entry_point() -> None:
    source = f"abstract contract A {{\n    function verify(bytes32 h) public {{ {RECOVER} }}\n}}\n"
    assert _supports(source) == [KEY_ONLY]


# --- Shapes that are easy to misread -------------------------------------------------------------


def test_sink_in_a_yul_function_belongs_to_the_solidity_function_around_it() -> None:
    source = (
        "contract C {\n"
        "    function verify(bytes32 h, address signer, bytes memory sig) external view "
        "returns (bool ok) {\n"
        "        assembly {\n"
        "            function recoverKey(hash) -> who {\n"
        "                mstore(0, hash)\n"
        "                pop(staticcall(gas(), 1, 0, 0x80, 0, 0x20))\n"
        "                who := mload(0)\n"
        "            }\n"
        "            ok := eq(recoverKey(h), signer)\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert _answers(source) == [(6, "0x01", KEY_ONLY)]
    assert "Function verify reaches this line" in _notes(source)[0]


def test_function_type_before_a_function_does_not_hide_it() -> None:
    source = _contract(
        "function (bytes32) internal view returns (address) recoverer;",
        f"function verify(bytes32 h) external {{ {RECOVER} }}",
    )
    assert _supports(source) == [KEY_ONLY]


def test_declaration_without_a_body_does_not_take_the_next_function() -> None:
    source = (
        "interface I { function isValidSignature(bytes32 h, bytes memory s) external view "
        "returns (bytes4); }\n" + _contract(f"function verify(bytes32 h) external {{ {RECOVER} }}")
    )
    assert _supports(source) == [KEY_ONLY]


def test_two_functions_on_one_line_are_not_assessed() -> None:
    source = (
        "contract C { function a(bytes32 h) external { "
        + RECOVER
        + " } function b() external { x = 1; } }\n"
    )
    assert _supports(source) == [NOT_ASSESSED]


def test_one_function_written_on_one_line_is_assessed() -> None:
    source = "contract C { function a(bytes32 h) external { " + RECOVER + " } }\n"
    assert _supports(source) == [KEY_ONLY]


@pytest.mark.parametrize(
    "source",
    [
        "contract C {\n    function verify(bytes32 h) external {\n        " + RECOVER + "\n",
        "contract C {\n    function verify(bytes32 h external {\n        "
        + RECOVER
        + "\n    }\n}\n",
        RECOVER + "\n",
        "}}}}\n" + RECOVER + "\n((((\n",
    ],
)
def test_source_with_unbalanced_brackets_is_not_assessed_and_never_raises(source: str) -> None:
    assert _supports(source) == [NOT_ASSESSED]


def test_comment_or_string_that_looks_like_a_check_does_not_change_the_answer() -> None:
    source = _contract(
        "function verify(bytes32 h, bytes memory sig) external {",
        "    // IERC1271(owner).isValidSignature(h, sig);",
        '    string memory text = "IERC1271(owner).isValidSignature(h, sig)";',
        f"    {RECOVER}",
        "}",
    )
    assert _answers(source) == [(5, "ecrecover", KEY_ONLY)]


def test_long_function_name_is_cut_in_the_note() -> None:
    name = "v" * (MAX_NOTE_NAME_CHARS * 40)
    source = _contract(f"function {name}(bytes32 h) external {{ {RECOVER} }}")
    (note,) = _notes(source)
    assert f"Function {'v' * MAX_NOTE_NAME_CHARS}... reaches this line" in note
    assert len(note) < MAX_SIGNER_NOTE_CHARS


def test_name_exactly_at_the_limit_is_quoted_whole() -> None:
    name = "v" * MAX_NOTE_NAME_CHARS
    source = _contract(f"function {name}(bytes32 h) external {{ {RECOVER} }}")
    assert f"Function {name} reaches this line" in _notes(source)[0]


def test_first_letter_of_a_name_keeps_its_case_in_the_note() -> None:
    source = _contract(
        f"function _checkSig(bytes32 h) internal view {{ {ASK} {RECOVER} }}",
    )
    assert "Function _checkSig also holds" in _notes(source)[0]
    source = _contract(f"function permitAll(bytes32 h) external {{ {RECOVER} }}")
    assert "Function permitAll reaches" in _notes(source)[0]


HOSTILE_NAMES = [
    "per\x1b[31mmit",
    "per‮mit",
    "per\u0000mit",
    "pérmit",
    "per\nmit",
    "per`mit",
]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_note_holds_only_plain_ascii_whatever_the_source_names_a_function(name: str) -> None:
    source = _contract(f"function {name}(bytes32 h) external {{ {RECOVER} }}")
    for finding in scan_solidity_source(source):
        note = str(finding["signer_note"])
        assert note.isascii()
        assert note.isprintable()
        assert finding["signer_support"] in SUPPORT_VALUES


def test_every_note_is_shorter_than_the_schema_allows() -> None:
    longest = max(
        len(str(finding["signer_note"]))
        for path in sorted(GOLDEN.glob("*.sol"))
        for finding in scan_solidity_file(str(path))
    )
    assert 0 < longest < MAX_SIGNER_NOTE_CHARS


# --- What the call on a line accepts -------------------------------------------------------------


def test_every_label_the_scanner_reports_has_a_kind() -> None:
    assert set(LABEL_KINDS) == set(scanner_patterns())


def test_every_kind_is_one_of_the_six() -> None:
    assert set(LABEL_KINDS.values()) == {KEY, CONTRACT, EITHER, CALLEE, ASKED, NO_ACCOUNT}


KIND_OF_PRIMITIVE: dict[PrimitiveType, str] = {
    PrimitiveType.ECRECOVER: KEY,
    PrimitiveType.ECDSA: KEY,
    PrimitiveType.SIGNATURE_CHECKER: EITHER,
    PrimitiveType.PERMIT2: EITHER,
    PrimitiveType.ERC1271: CONTRACT,
    PrimitiveType.ERC2612_PERMIT: CALLEE,
    PrimitiveType.ERC721_PERMIT: CALLEE,
    PrimitiveType.ERC4337_VALIDATION: ASKED,
    PrimitiveType.ERC4337_AGGREGATOR: CALLEE,
    PrimitiveType.P256: NO_ACCOUNT,
    PrimitiveType.RSA: NO_ACCOUNT,
    PrimitiveType.BN254_PRECOMPILE: NO_ACCOUNT,
    PrimitiveType.BLS12_PRECOMPILE: NO_ACCOUNT,
    PrimitiveType.MODEXP_PRECOMPILE: NO_ACCOUNT,
}


def test_every_primitive_type_has_a_kind() -> None:
    assert set(KIND_OF_PRIMITIVE) == set(PrimitiveType)


@pytest.mark.parametrize("pattern", scanner_patterns())
def test_kind_of_a_label_agrees_with_its_primitive_type(pattern: str) -> None:
    assert LABEL_KINDS[pattern] == KIND_OF_PRIMITIVE[map_matched_pattern_to_primitive(pattern)]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("SignatureChecker.isValidSignatureNow(signer, h, sig)", EITHER),
        ("SignatureChecker.isValidSignatureNowCalldata(signer, h, sig)", EITHER),
        ("SignatureChecker.areValidSignaturesNow(h, signers, sigs)", EITHER),
        ("SignatureChecker.isValidERC1271SignatureNow(signer, h, sig)", CONTRACT),
        ("SignatureChecker.isValidERC1271SignatureNowCalldata(signer, h, sig)", CONTRACT),
        ("SignatureChecker.isValidERC6492SignatureNow(signer, h, sig)", EITHER),
        ("a.isValidERC1271SignatureNow(h, s) || b.isValidSignatureNow(h, s)", EITHER),
        ("a.isValidERC1271SignatureNow(h, s) && b.isValidERC1271SignatureNow(h, s)", CONTRACT),
        (")", EITHER),
        ("", EITHER),
    ],
)
@pytest.mark.parametrize("label", ["SignatureChecker.", "SignatureCheckerLib."])
def test_erc1271_only_member_of_a_checker_library_asks_a_contract(
    label: str, line: str, expected: str
) -> None:
    assert line_kind(label, line) == expected


def test_line_does_not_change_the_kind_of_any_other_label() -> None:
    line = "x.isValidERC1271SignatureNow(h, s)"
    for pattern in scanner_patterns():
        if pattern not in ("SignatureChecker.", "SignatureCheckerLib."):
            assert line_kind(pattern, line) == LABEL_KINDS[pattern]


@pytest.mark.parametrize("pattern", ["", "ECRECOVER", "ecrecover ", "0x02", "unknown"])
def test_label_that_is_not_known_has_no_kind_and_is_not_assessed(pattern: str) -> None:
    assert line_kind(pattern, "ecrecover(h, v, r, s)") is None
    assert assess_signer_support("contract C {}\n", [(0, pattern)]) == [
        SignerAnswer(NOT_ASSESSED, "This kind of finding has no signer answer.")
    ]


def test_erc1271_only_checker_call_is_contract_only_at_an_entry_point() -> None:
    source = _contract(
        "function act(bytes32 h, bytes memory sig) external {",
        "    require(SignatureChecker.isValidERC1271SignatureNow(owner, h, sig));",
        "}",
    )
    assert _answers(source) == [(3, "SignatureChecker.", CONTRACT_ONLY)]


def test_erc1271_only_checker_call_is_the_contract_half_of_a_key_recovery() -> None:
    source = _contract(
        "function act(bytes32 h, bytes memory sig) external {",
        "    if (ECDSA.recover(h, sig) == owner) return;",
        "    require(SignatureCheckerLib.isValidERC1271SignatureNow(owner, h, sig));",
        "}",
    )
    assert _supports(source) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]


# --- The function itself -----------------------------------------------------------------------


def test_answers_come_back_one_for_each_finding_in_the_order_given() -> None:
    source = prepare_source_for_scan(
        _contract(
            f"function a(bytes32 h) external {{ {RECOVER} }}",
            "function b() external { token.permit(o, s, v, d, v, r, s); }",
            "function c(bytes memory i) external { address(0x05).staticcall(i); }",
        )
    )
    answers = assess_signer_support(source, [(3, "0x05"), (1, "ecrecover"), (2, "permit")])
    assert [answer.support for answer in answers] == [NOT_APPLICABLE, KEY_ONLY, CALLEE_DECIDES]


def test_no_findings_give_no_answers() -> None:
    assert assess_signer_support("contract C {}\n", []) == []
    assert assess_signer_support("", []) == []


@pytest.mark.parametrize("line_index", [-1, 5, 10_000])
def test_line_outside_the_source_is_not_assessed_and_never_raises(line_index: int) -> None:
    (answer,) = assess_signer_support("contract C {}\n", [(line_index, "ecrecover")])
    assert answer.support == NOT_ASSESSED


def test_answer_does_not_depend_on_the_order_names_are_walked_in() -> None:
    source = _contract(
        f"function _k(bytes32 h) internal view {{ {RECOVER} }}",
        "function zeta(bytes32 h) external { _k(h); }",
        "function alpha(bytes32 h) external { _k(h); }",
    )
    assert {_notes(source)[0] for _ in range(5)} == {
        "Recovers the signer of a secp256k1 signature. Function zeta reaches this line and "
        "no ERC-1271 check: a contract account cannot be the signer this line recovers."
    }


def test_support_values_are_the_schema_values() -> None:
    assert list(SUPPORT_VALUES) == [member.value for member in SignerSupport]


def test_scan_keeps_its_five_keys_and_adds_the_signer_and_key_check_keys() -> None:
    (finding,) = scan_solidity_source(_contract(f"function f() external {{ {RECOVER} }}"))
    assert list(finding) == [
        "file_path",
        "line_number",
        "matched_pattern",
        "sink_line",
        "context_window",
        "signer_support",
        "signer_note",
        "signer_order",
        "expected_signer",
        "signature_form",
        "key_check_note",
        "key_check_call",
    ]


# --- Real code in the golden dataset -------------------------------------------------------------


def _golden(name: str) -> list[tuple[int, str, str]]:
    return [
        (
            int(finding["line_number"]),
            str(finding["matched_pattern"]),
            str(finding["signer_support"]),
        )
        for finding in scan_solidity_file(str(GOLDEN / name))
    ]


def test_golden_permit_is_key_only() -> None:
    assert _golden("ERC20Permit.sol") == [(15, "ECDSA.", KEY_ONLY)]


def test_golden_safe_holds_both_checks_in_one_function() -> None:
    assert _golden("Safe.sol") == [
        (315, "isValidSignature", KEY_OR_CONTRACT),
        (325, "ecrecover", KEY_OR_CONTRACT),
        (329, "ecrecover", KEY_OR_CONTRACT),
    ]


def test_golden_signature_checker_call_accepts_either() -> None:
    assert _golden("SignatureChecker.sol") == [(20, "SignatureChecker.", KEY_OR_CONTRACT)]


def test_golden_ecdsa_library_has_unknown_callers() -> None:
    assert _golden("ECDSA.sol") == [(148, "ecrecover", CALLERS_UNKNOWN)]


def test_golden_fallback_handler_is_key_only() -> None:
    assert _golden("CompatibilityFallbackHandler.sol") == [(9, "ecrecover", KEY_ONLY)]


@pytest.mark.parametrize(
    "name", ["BLS12Verifier.sol", "Groth16Verifier.sol", "Modexp.sol", "P256.sol", "RSA.sol"]
)
def test_golden_sources_without_an_account_check_are_not_applicable(name: str) -> None:
    supports = {support for _line, _pattern, support in _golden(name)}
    assert supports == {NOT_APPLICABLE}


def test_golden_dataset_produces_every_value_but_three() -> None:
    """The three others are covered on minimal sources and on the hand labels."""
    seen = {
        support
        for path in sorted(GOLDEN.glob("*.sol"))
        for _line, _pattern, support in _golden(path.name)
    }
    assert seen == {KEY_ONLY, KEY_OR_CONTRACT, CALLERS_UNKNOWN, NOT_APPLICABLE}


# --- Hand labels -------------------------------------------------------------------------------


def _labels() -> list[dict[str, Any]]:
    labels: list[dict[str, Any]] = json.loads(LABELS_PATH.read_text(encoding="utf-8"))["labels"]
    return labels


def test_hand_labels_are_well_formed() -> None:
    labels = _labels()
    assert len(labels) == 68
    keys = {
        (label["split"], label["path"], label["line_number"], label["matched_pattern"])
        for label in labels
    }
    assert len(keys) == len(labels)
    for label in labels:
        assert set(label) == {"split", "path", "line_number", "matched_pattern", "expected", "why"}
        assert label["split"] in ("heldout", "untouched")
        assert label["expected"] in (
            KEY_ONLY,
            CONTRACT_ONLY,
            KEY_OR_CONTRACT,
            CALLERS_UNKNOWN,
            CONTRACT_FIXED_LENGTH,
        )
        assert label["why"].strip()


def test_hand_labels_cover_every_key_contract_and_checker_finding() -> None:
    wanted = {
        "ecrecover",
        "0x01",
        "ECDSA.",
        "isValidSignature",
        "SignatureChecker.",
        "SignatureCheckerLib.",
    }
    labelled = {
        (label["split"], label["path"], label["line_number"], label["matched_pattern"])
        for label in _labels()
    }
    found = set()
    for split in ("heldout", "untouched"):
        root = REPO_ROOT / "evals" / f"{split}_dataset"
        for path in sorted((root / "sources").rglob("*.sol")):
            for finding in scan_solidity_file(str(path)):
                if finding["matched_pattern"] in wanted:
                    found.add(
                        (
                            split,
                            path.relative_to(root).as_posix(),
                            finding["line_number"],
                            finding["matched_pattern"],
                        )
                    )
    assert found == labelled


def test_answer_agrees_with_every_hand_label() -> None:
    scans: dict[Path, list[dict[str, str | int]]] = {}
    disagreements = []
    for label in _labels():
        path = REPO_ROOT / "evals" / f"{label['split']}_dataset" / label["path"]
        if path not in scans:
            scans[path] = scan_solidity_file(str(path))
        (finding,) = [
            found
            for found in scans[path]
            if found["line_number"] == label["line_number"]
            and found["matched_pattern"] == label["matched_pattern"]
        ]
        if finding["signer_support"] != label["expected"]:
            disagreements.append((label["path"], label["line_number"], finding["signer_support"]))
    assert disagreements == []


def test_readme_states_the_agreement_with_the_hand_labels() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    count = len(_labels())
    assert f"{count} of {count} hand labels" in readme


# --- The schema --------------------------------------------------------------------------------


def _finding_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file_path": "A.sol",
        "line_number": 3,
        "primitive_type": "ECRECOVER",
        "usage_category": "OTHER",
        "migration_difficulty": "UNKNOWN",
        "matched_pattern": "ecrecover",
        "sink_line": "ecrecover(h, v, r, s);",
        "context_window": "ecrecover(h, v, r, s);\n",
    }
    payload.update(overrides)
    return payload


def test_signer_fields_default_when_omitted() -> None:
    finding = CryptographicFinding.model_validate(_finding_payload())
    assert finding.signer_support is SignerSupport.NOT_ASSESSED
    assert finding.signer_note == ""


@pytest.mark.parametrize("member", list(SignerSupport))
def test_each_signer_support_value_is_accepted_and_round_trips(member: SignerSupport) -> None:
    finding = CryptographicFinding.model_validate(
        _finding_payload(signer_support=member.value, signer_note="A note.")
    )
    assert finding.signer_support is member
    again = CryptographicFinding.model_validate_json(finding.model_dump_json())
    assert again == finding
    assert json.loads(finding.model_dump_json())["signer_support"] == member.value


@pytest.mark.parametrize("value", ["", "key_only", "KEY", "EITHER", None, 1, ["KEY_ONLY"]])
def test_unknown_signer_support_value_is_refused(value: object) -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(signer_support=value))


@pytest.mark.parametrize("value", [None, 1, ["a note"]])
def test_signer_note_that_is_not_text_is_refused(value: object) -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(signer_note=value))


def test_signer_note_at_the_limit_is_accepted_and_one_past_it_is_refused() -> None:
    CryptographicFinding.model_validate(_finding_payload(signer_note="n" * MAX_SIGNER_NOTE_CHARS))
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(
            _finding_payload(signer_note="n" * (MAX_SIGNER_NOTE_CHARS + 1))
        )


def test_unknown_field_beside_the_signer_fields_is_refused() -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(signer_kind="KEY"))


def test_report_with_signer_fields_round_trips() -> None:
    report = AuditReport.model_validate(
        {"findings": [_finding_payload(signer_support="KEY_ONLY", signer_note="Why.")]}
    )
    assert AuditReport.model_validate_json(report.model_dump_json()) == report


def test_signer_fields_reads_the_keys_of_a_scanner_finding() -> None:
    assert signer_fields(
        {"signer_support": "KEY_OR_CONTRACT", "signer_note": "Why.", "signer_order": "KEY_FIRST"}
    ) == {
        "signer_support": SignerSupport.KEY_OR_CONTRACT,
        "signer_note": "Why.",
        "signer_order": SignerOrder.KEY_FIRST,
        "expected_signer": ExpectedSigner.NOT_READ,
        "signature_form": SignatureForm.NOT_READ,
        "key_check_note": "",
        "key_check_call": "",
    }


def test_signer_fields_of_a_finding_without_an_order_has_none_read() -> None:
    assert signer_fields({"signer_support": "KEY_ONLY", "signer_note": "Why."}) == {
        "signer_support": SignerSupport.KEY_ONLY,
        "signer_note": "Why.",
        "signer_order": SignerOrder.NOT_READ,
        "expected_signer": ExpectedSigner.NOT_READ,
        "signature_form": SignatureForm.NOT_READ,
        "key_check_note": "",
        "key_check_call": "",
    }


def test_signer_fields_of_a_finding_without_them_is_not_assessed() -> None:
    assert signer_fields({}) == {
        "signer_support": SignerSupport.NOT_ASSESSED,
        "signer_note": "",
        "signer_order": SignerOrder.NOT_READ,
        "expected_signer": ExpectedSigner.NOT_READ,
        "signature_form": SignatureForm.NOT_READ,
        "key_check_note": "",
        "key_check_call": "",
    }


@pytest.mark.parametrize("value", ["", "key_first", "KEY", "ECDSA_FIRST", None, 3])
def test_signer_fields_refuses_a_value_that_is_not_a_signer_order(value: object) -> None:
    with pytest.raises(ValueError, match="SignerOrder"):
        signer_fields({"signer_support": "KEY_OR_CONTRACT", "signer_order": value})


@pytest.mark.parametrize("value", ["", "key_only", "EITHER", None, 3])
def test_signer_fields_refuses_a_value_that_is_not_a_signer_support(value: object) -> None:
    with pytest.raises(ValueError, match="SignerSupport"):
        signer_fields({"signer_support": value})


def test_signer_fields_reads_the_key_check_of_a_scanner_finding() -> None:
    fields = signer_fields(
        {
            "signer_support": "KEY_ONLY",
            "signer_note": "Why.",
            "expected_signer": "FROM_SIGNATURE",
            "signature_form": "FIXED_VALUES",
            "key_check_note": "What a fix needs.",
        }
    )
    assert fields["expected_signer"] is ExpectedSigner.FROM_SIGNATURE
    assert fields["signature_form"] is SignatureForm.FIXED_VALUES
    assert fields["key_check_note"] == "What a fix needs."


@pytest.mark.parametrize("value", ["", "named", "KEY", "KNOWN", None, 3])
def test_signer_fields_refuses_a_value_that_is_not_an_expected_signer(value: object) -> None:
    with pytest.raises(ValueError, match="ExpectedSigner"):
        signer_fields({"signer_support": "KEY_ONLY", "expected_signer": value})


@pytest.mark.parametrize("value", ["", "bytes", "V_R_S", "FIXED", None, 3])
def test_signer_fields_refuses_a_value_that_is_not_a_signature_form(value: object) -> None:
    with pytest.raises(ValueError, match="SignatureForm"):
        signer_fields({"signer_support": "KEY_ONLY", "signature_form": value})


# --- The key check in the report schema -------------------------------------------------------


def test_key_check_fields_default_when_omitted() -> None:
    finding = CryptographicFinding.model_validate(_finding_payload())
    assert finding.expected_signer is ExpectedSigner.NOT_READ
    assert finding.signature_form is SignatureForm.NOT_READ
    assert finding.key_check_note == ""


@pytest.mark.parametrize("signer", list(ExpectedSigner))
@pytest.mark.parametrize("form", list(SignatureForm))
def test_each_key_check_value_is_accepted_and_round_trips(
    signer: ExpectedSigner, form: SignatureForm
) -> None:
    finding = CryptographicFinding.model_validate(
        _finding_payload(
            expected_signer=signer.value, signature_form=form.value, key_check_note="A note."
        )
    )
    assert finding.expected_signer is signer
    assert finding.signature_form is form
    again = CryptographicFinding.model_validate_json(finding.model_dump_json())
    assert again == finding
    dumped = json.loads(finding.model_dump_json())
    assert dumped["expected_signer"] == signer.value
    assert dumped["signature_form"] == form.value
    assert dumped["key_check_note"] == "A note."


def test_the_key_check_values_are_the_ones_the_scanner_writes() -> None:
    assert {member.value for member in ExpectedSigner} == {"NAMED", "FROM_SIGNATURE", "NOT_READ"}
    assert {member.value for member in SignatureForm} == {"BYTES", "FIXED_VALUES", "NOT_READ"}


@pytest.mark.parametrize("value", ["", "named", "KEY", "BYTES", None, 1, ["NAMED"]])
def test_unknown_expected_signer_value_is_refused(value: object) -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(expected_signer=value))


@pytest.mark.parametrize("value", ["", "bytes", "NAMED", "V_R_S", None, 1, ["BYTES"]])
def test_unknown_signature_form_value_is_refused(value: object) -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(signature_form=value))


@pytest.mark.parametrize("value", [None, 1, ["a note"]])
def test_key_check_note_that_is_not_text_is_refused(value: object) -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(key_check_note=value))


def test_key_check_note_at_the_limit_is_accepted_and_one_past_it_is_refused() -> None:
    CryptographicFinding.model_validate(
        _finding_payload(key_check_note="n" * MAX_KEY_CHECK_NOTE_CHARS)
    )
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(
            _finding_payload(key_check_note="n" * (MAX_KEY_CHECK_NOTE_CHARS + 1))
        )


def test_unknown_field_beside_the_key_check_fields_is_refused() -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(_finding_payload(key_check="NAMED"))


def test_report_with_key_check_fields_round_trips() -> None:
    report = AuditReport.model_validate(
        {
            "findings": [
                _finding_payload(
                    signer_support="KEY_ONLY",
                    expected_signer="NAMED",
                    signature_form="BYTES",
                    key_check_note="What a fix needs.",
                )
            ]
        }
    )
    again = AuditReport.model_validate_json(report.model_dump_json())
    assert again == report
    assert again.findings[0].key_check_note == "What a fix needs."


# --- The key check in the published index -----------------------------------------------------


def _indexed(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "finding_id": "corpus:File.sol:1",
        "corpus_id": "corpus",
        "revision": "r1",
        "file_path": "File.sol",
        "line_number": 1,
        "primitive_type": "ECRECOVER",
        "matched_pattern": "ecrecover",
        "sink_line": "ecrecover(h, v, r, s);",
        "context_window": "ecrecover(h, v, r, s);",
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "HIGH",
    }
    payload.update(overrides)
    return payload


def test_indexed_finding_key_check_fields_default_when_omitted() -> None:
    finding = IndexedFinding.model_validate(_indexed())
    assert finding.expected_signer is ExpectedSigner.NOT_READ
    assert finding.signature_form is SignatureForm.NOT_READ
    assert finding.key_check_note == ""


def test_indexed_finding_with_a_key_check_round_trips() -> None:
    finding = IndexedFinding.model_validate(
        _indexed(expected_signer="NAMED", signature_form="FIXED_VALUES", key_check_note="A note.")
    )
    assert IndexedFinding.model_validate_json(finding.model_dump_json()) == finding
    assert json.loads(finding.model_dump_json())["key_check_note"] == "A note."


@pytest.mark.parametrize("field", ["expected_signer", "signature_form"])
@pytest.mark.parametrize("value", ["", "named", "KEY_ONLY", None, 1])
def test_indexed_finding_refuses_an_unknown_key_check_value(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        IndexedFinding.model_validate(_indexed(**{field: value}))


def test_indexed_finding_key_check_note_is_limited() -> None:
    IndexedFinding.model_validate(_indexed(key_check_note="n" * MAX_KEY_CHECK_NOTE_CHARS))
    with pytest.raises(ValidationError):
        IndexedFinding.model_validate(_indexed(key_check_note="n" * (MAX_KEY_CHECK_NOTE_CHARS + 1)))
    with pytest.raises(ValidationError):
        IndexedFinding.model_validate(_indexed(key_check_note=None))


# --- Reports -----------------------------------------------------------------------------------

PERMIT_SOURCE = _contract(f"function permit(bytes32 h) external {{ {RECOVER} }}")


def _sink() -> dict[str, str | int]:
    (sink,) = scan_solidity_source(PERMIT_SOURCE, file_path="Token.sol")
    return sink


def test_scan_only_finding_carries_the_scanner_answer() -> None:
    finding = sink_to_scan_only_finding(_sink())
    assert finding.signer_support is SignerSupport.KEY_ONLY
    assert finding.signer_note.startswith("Recovers the signer of a secp256k1 signature.")


def test_scan_only_finding_from_an_older_scanner_is_not_assessed() -> None:
    sink = _sink()
    del sink["signer_support"], sink["signer_note"]
    finding = sink_to_scan_only_finding(sink)
    assert (finding.signer_support, finding.signer_note) == (SignerSupport.NOT_ASSESSED, "")


def test_source_audit_report_carries_the_answer_as_json() -> None:
    report = run_source_audit(PERMIT_SOURCE, file_name="Token.sol")
    (finding,) = json.loads(report.model_dump_json())["findings"]
    assert finding["signer_support"] == "KEY_ONLY"
    assert "Function permit reaches this line" in finding["signer_note"]


def test_classified_finding_keeps_the_scanner_answer() -> None:
    classification = ClassificationPayload.model_validate(
        {"usage_category": "TOKEN_PERMIT", "migration_difficulty": "HIGH"}
    )
    finding = merge_sink_with_classification(_sink(), classification)
    assert finding.signer_support is SignerSupport.KEY_ONLY
    assert "Function permit reaches this line" in finding.signer_note


@pytest.mark.parametrize("field", ["signer_support", "signer_note"])
def test_model_reply_that_sets_a_signer_field_is_refused(field: str) -> None:
    reply = json.dumps(
        {"usage_category": "TOKEN_PERMIT", "migration_difficulty": "LOW", field: "KEY_OR_CONTRACT"}
    )
    with pytest.raises(ValidationError):
        parse_classification_payload(reply)


def test_finding_left_unclassified_keeps_the_scanner_answer() -> None:
    finding = unclassified_finding(_sink())
    assert finding.signer_support is SignerSupport.KEY_ONLY


def test_browser_scanner_returns_both_signer_fields() -> None:
    outcome = json.loads(scan_to_json(PERMIT_SOURCE, "Token.sol"))
    (finding,) = outcome["findings"]
    assert finding["signer_support"] == "KEY_ONLY"
    assert "Function permit reaches this line" in finding["signer_note"]


def test_markdown_report_has_wording_for_every_value() -> None:
    assert set(SIGNER_SUPPORT_TEXT) == set(SignerSupport)
    assert all(text.strip() for text in SIGNER_SUPPORT_TEXT.values())
    assert len(set(SIGNER_SUPPORT_TEXT.values())) == len(SignerSupport)


@pytest.mark.parametrize(
    "member", [m for m in SignerSupport if m is not SignerSupport.NOT_ASSESSED]
)
def test_markdown_report_shows_the_answer_and_its_note(member: SignerSupport) -> None:
    finding = CryptographicFinding.model_validate(
        _finding_payload(signer_support=member.value, signer_note="Why it is so.")
    )
    text = render_markdown_report(AuditReport(findings=[finding]))
    assert f"- **Accepted signer:** {SIGNER_SUPPORT_TEXT[member]}. Why it is so." in text


def test_markdown_report_of_a_scan_shows_the_key_only_answer() -> None:
    text = render_markdown_report(build_scan_only_report([_sink()]))
    assert "- **Accepted signer:** a key holder only. Recovers the signer" in text


def test_markdown_report_leaves_the_line_out_when_nothing_was_assessed() -> None:
    finding = CryptographicFinding.model_validate(_finding_payload())
    assert "Accepted signer" not in render_markdown_report(AuditReport(findings=[finding]))


def test_markdown_report_shows_a_note_even_when_not_assessed() -> None:
    finding = CryptographicFinding.model_validate(_finding_payload(signer_note="No function."))
    text = render_markdown_report(AuditReport(findings=[finding]))
    assert "- **Accepted signer:** not assessed. No function." in text


def test_markdown_report_shows_control_characters_in_a_note_as_placeholders() -> None:
    finding = CryptographicFinding.model_validate(
        _finding_payload(signer_support="KEY_ONLY", signer_note="Why \x1b[31m it ‮ is.")
    )
    text = render_markdown_report(AuditReport(findings=[finding]))
    assert "\x1b" not in text
    assert "‮" not in text
    assert "Why �[31m it � is." in text


# --- Cost --------------------------------------------------------------------------------------

SIZE = 600_000
ENTRY_SINK = "contract S { function s(bytes32 h) public { " + RECOVER + " } }\n"
SLOW_SOURCES: dict[str, str] = {
    "heads-without-bodies": ENTRY_SINK + "function f() " * (SIZE // 13),
    "heads-with-unclosed-parameters": ENTRY_SINK + "function f(" * (SIZE // 11),
    "modifier-heads": ENTRY_SINK + "modifier m " * (SIZE // 11),
    "unclosed-bodies": ENTRY_SINK + "function f() { " * (SIZE // 15),
    "unclosed-brackets": ENTRY_SINK + "(" * SIZE,
    "closers-only": ENTRY_SINK + "}" * SIZE,
    "call-chain": (
        "contract C {\n"
        + "".join(f"function f{i}() internal {{ f{i + 1}(); }}\n" for i in range(SIZE // 40))
        + f"function f{SIZE // 40}() internal {{ {RECOVER} }}\n"
        + "function go() external { f0(); }\n}\n"
    ),
    "one-name-many-times": (
        "contract C {\n"
        + f"function f() internal {{ f(); {RECOVER} }}\n" * 400
        + "function f() internal { f(); }\n" * (SIZE // 31)
        + "}\n"
    ),
    "many-entries": (
        "contract C {\n"
        + "".join(
            f"function e{i}() external {{ a{i % 7}(); b{i % 5}(); }}\n" for i in range(SIZE // 50)
        )
        + "".join(
            f"function a{i}() internal {{ {RECOVER} {ASK} a{(i + 1) % 7}(); }}\n" for i in range(7)
        )
        + "".join(f"function b{i}() internal {{ {RECOVER} }}\n" for i in range(5))
        + "}\n"
    ),
    "many-modifiers-in-headers": (
        "contract C {\n"
        + "".join(f"modifier m{i}() {{ {RECOVER} _; }}\n" for i in range(200))
        + ("function f() external " + " ".join(f"m{i}" for i in range(200)) + " {}\n")
        * (SIZE // 1200)
        + "}\n"
    ),
    "call-with-many-arguments": (
        "contract C {\n"
        f"function f(bytes32 h) internal {{ {RECOVER} }}\n"
        "function go(bytes32 h) external { f(" + "h, " * (SIZE // 3) + "h); f(h); }\n}\n"
    ),
    "calls-inside-calls": (
        "contract C {\n"
        f"function f(bytes32 h) internal returns (bytes32) {{ {RECOVER} }}\n"
        "function go(bytes32 h) external { "
        + "f(" * (SIZE // 3)
        + "h"
        + ")" * (SIZE // 3)
        + "; }\n}\n"
    ),
    "calls-with-many-arguments-inside-calls": (
        "contract C {\n"
        f"function f(bytes32 h) internal returns (bytes32) {{ {RECOVER} }}\n"
        "function go(bytes32 h) external { "
        + ("f(" + "h, " * 300) * (SIZE // 1000)
        + "h"
        + ")" * (SIZE // 1000)
        + "; f(h); }\n}\n"
    ),
    "calls-that-never-close": (
        "contract C {\n"
        f"function f(bytes32 h) internal {{ {RECOVER} }}\n"
        "function go(bytes32 h) external { " + "f(h, " * (SIZE // 5) + "}\n}\n"
    ),
    "options-that-never-close": ENTRY_SINK + "s{a " * (SIZE // 4),
    "options-without-a-call": ENTRY_SINK + "s{a} " * (SIZE // 5),
    "long-options-on-many-calls": (
        "contract C {\n"
        f"function f(bytes32 h) public {{ {RECOVER} }}\n"
        "function go(bytes32 h) external { "
        + ("this.f{gas: " + "1 + " * 200 + "1}(h); ") * (SIZE // 820)
        + "}\n}\n"
    ),
    "named-arguments-in-deep-braces": (
        "contract C {\n"
        f"function f(bytes32 h) internal {{ {RECOVER} }}\n"
        "function go(bytes32 h) external { f(" + "{" * (SIZE // 2) + "}" * (SIZE // 2) + "); }\n}\n"
    ),
    "names-then-spaces": ENTRY_SINK + ("a" + " " * 200) * (SIZE // 201),
    "one-long-name": ENTRY_SINK + "function " + "a" * SIZE + "() public { }",
}

EXPECTED_SLOW: dict[str, set[str]] = {
    "call-chain": {KEY_ONLY},
    "one-name-many-times": {CALLERS_UNKNOWN},
    "many-entries": {KEY_OR_CONTRACT},
    "many-modifiers-in-headers": {KEY_ONLY},
    "call-with-many-arguments": {KEY_ONLY},
    "calls-inside-calls": {KEY_ONLY},
    "calls-with-many-arguments-inside-calls": {KEY_ONLY},
    "calls-that-never-close": {CALLERS_UNKNOWN},
    "long-options-on-many-calls": {KEY_ONLY},
    "named-arguments-in-deep-braces": {KEY_ONLY},
}


@pytest.mark.parametrize("name", sorted(SLOW_SOURCES))
def test_source_written_to_be_slow_is_assessed_within_the_time_budget(name: str) -> None:
    source = SLOW_SOURCES[name]
    started = time.perf_counter()
    findings = scan_solidity_source(source)
    elapsed = time.perf_counter() - started
    assert elapsed < TIME_BUDGET_SECONDS, f"{name} took {elapsed:.2f}s"
    assert findings
    supports = {str(finding["signer_support"]) for finding in findings}
    assert supports == EXPECTED_SLOW.get(name, {KEY_ONLY})


def test_time_grows_in_step_with_the_size_of_a_call_chain() -> None:
    def chain(length: int) -> str:
        return (
            "contract C {\n"
            + "".join(f"function f{i}() internal {{ f{i + 1}(); }}\n" for i in range(length))
            + f"function f{length}() internal {{ {RECOVER} }}\n"
            + "function go() external { f0(); }\n}\n"
        )

    def timed(source: str) -> float:
        prepared = prepare_source_for_scan(source)
        line = source.count("\n") - 3
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            (answer,) = assess_signer_support(prepared, [(line, "ecrecover")])
            best = min(best, time.perf_counter() - started)
            assert answer.support == KEY_ONLY
        return best

    small, large = timed(chain(2_000)), timed(chain(16_000))
    assert large < small * 40, f"8 times the source took {large / small:.0f} times as long"


# --- Boundaries --------------------------------------------------------------------------------


@pytest.mark.parametrize("module", ["signer_support", "functions"])
def test_signer_modules_use_the_standard_library_and_scanner_only(module: str) -> None:
    tree = ast.parse((REPO_ROOT / "src" / "scanner" / f"{module}.py").read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    assert roots - {"scanner"} <= set(sys.stdlib_module_names)


def test_signer_support_does_not_import_the_scanner_entry_module() -> None:
    """``sink_scanner`` imports this module, so the reverse would be a cycle."""
    text = (REPO_ROOT / "src" / "scanner" / "signer_support.py").read_text(encoding="utf-8")
    assert "sink_scanner" not in text.replace("``scanner_patterns()``", "")


class _RecordingClient:
    """A model client that records each prompt and gives one fixed reply."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.prompts.append(prompt)
        return json.dumps({"usage_category": "TOKEN_PERMIT", "migration_difficulty": "HIGH"})


def test_model_is_not_shown_the_signer_answer_and_the_finding_keeps_it() -> None:
    from llm.classifier import classify_sink

    client = _RecordingClient()
    sink = _sink()
    finding = classify_sink(sink, client)
    assert client.prompts
    for prompt in client.prompts:
        assert "signer_support" not in prompt
        assert "KEY_ONLY" not in prompt
        assert str(sink["signer_note"]) not in prompt
    assert finding.signer_support is SignerSupport.KEY_ONLY
    assert finding.signer_note == sink["signer_note"]
