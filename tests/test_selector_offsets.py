"""A selector stored at any byte of a memory word, and a call that starts there (issue #93)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner import assembly_selector_calls
from scanner.assembly_selector_calls import (
    ERC1271_SELECTOR,
    LEFT_ALIGNED_OFFSET,
    RIGHT_ALIGNED_OFFSET,
    SelectorWord,
    find_assembly_selector_calls,
    selector_word,
)
from scanner.signature_functions import (
    ERC20_PERMIT_PATTERN,
    ERC1271_PATTERN,
    PATTERN_BY_SELECTOR,
    SIGNATURE_FUNCTIONS,
)
from scanner.sink_scanner import prepare_source_for_scan, scan_solidity_file

REPO_ROOT = Path(__file__).resolve().parents[1]

ERC2612 = 0xD505ACCF
DAI = 0x8FCBAF0C
# The selector followed by 12 zero bytes, as Solady writes it.
ERC2612_MID = "0xd505accf000000000000000000000000"
DAI_MID = "0x8fcbaf0c000000000000000000000000"
ERC1271_MID = "0x1626ba7e000000000000000000000000"


def _find(source: str) -> list[tuple[int, str]]:
    """1-based lines of assembly signature calls in ``source``."""
    return [
        (line + 1, pattern)
        for line, pattern in find_assembly_selector_calls(prepare_source_for_scan(source))
    ]


def _function(assembly_body: str, *, members: str = "") -> str:
    """Wrap an assembly body in a contract; the body starts on line 5."""
    return (
        "contract C {\n"
        f"    {members}\n"
        "    function f(address token, address signer, bytes32 x) internal {\n"
        "        assembly {\n"
        f"{assembly_body}"
        "        }\n"
        "    }\n"
        "}\n"
    )


def _shifted(selector: int, offset: int) -> str:
    """The literal that puts ``selector`` at byte ``offset`` of the stored word."""
    return hex(selector << ((RIGHT_ALIGNED_OFFSET - offset) * 8))


# --- The stored word ---------------------------------------------------------------


def test_offset_names_cover_the_two_ends_of_a_word() -> None:
    assert LEFT_ALIGNED_OFFSET == 0
    assert RIGHT_ALIGNED_OFFSET == 28


@pytest.mark.parametrize("offset", range(29))
def test_selector_word_reads_a_selector_at_every_byte_offset(offset: int) -> None:
    for function in SIGNATURE_FUNCTIONS:
        literal = _shifted(function.selector, offset)
        assert selector_word(literal) == SelectorWord(function.selector, offset)


@pytest.mark.parametrize("shift_bytes", range(29))
def test_shl_moves_the_selector_towards_the_start_of_the_word(shift_bytes: int) -> None:
    word = selector_word(f"shl({shift_bytes * 8}, 0x1626ba7e)")
    assert word == SelectorWord(ERC1271_SELECTOR, RIGHT_ALIGNED_OFFSET - shift_bytes)


@pytest.mark.parametrize(
    ("expression", "offset"),
    [
        (ERC1271_MID, 16),
        ("shl(96, 0x1626ba7e)", 16),
        ("shl(0x60, 0x1626ba7e)", 16),
        ("shl(8, 0x1626ba7e00)", 26),
        ("shl(0, 0x1626ba7e)", 28),
        ("shl(128, 0x1626ba7e000000000000000000000000)", 0),
        ("shl(96, shl(32, 0x1626ba7e))", 12),
    ],
)
def test_selector_word_offsets(expression: str, offset: int) -> None:
    assert selector_word(expression) == SelectorWord(ERC1271_SELECTOR, offset)


@pytest.mark.parametrize(
    "expression",
    [
        "0xd505accf000000000000000000000001",
        "0xd505accf00000000000000000000000100",
        "0x01d505accf000000000000000000000000",
        "0xd505accf" + "00" * 29,
        "0xd505accf" + "00" * 40,
        "0xd505acc" + "0" * 24,
        "0xd505accf0",
        "0x36c78516000000000000000000000000",
        "0x23b872dd000000000000000000000000",
        "shl(100, 0xd505accf)",
        "shl(4, 0xd505accf)",
        "shl(232, 0xd505accf)",
        "shl(256, 0xd505accf)",
        "shl(8, 0xd505accf" + "00" * 28 + ")",
        "shl(-8, 0xd505accf)",
        "shl(x, 0xd505accf)",
        "shl(96, x)",
        "shr(96, 0xd505accf000000000000000000000000)",
        "or(0xd505accf000000000000000000000000, x)",
        "0x00",
    ],
)
def test_values_that_are_not_a_selector_followed_by_zero_bytes(expression: str) -> None:
    assert selector_word(expression) is None


def test_no_tracked_selector_is_another_one_shifted_by_whole_bytes() -> None:
    """Otherwise a stored word could be read as two selectors at different offsets."""
    selectors = [function.selector for function in SIGNATURE_FUNCTIONS]
    for first in selectors:
        for shift_bytes in range(1, 4):
            assert first << (shift_bytes * 8) not in selectors


def test_a_word_that_reads_as_two_tracked_selectors_is_not_resolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    table = {0x11223300: "first", 0x00112233: "second"}
    monkeypatch.setattr(assembly_selector_calls, "PATTERN_BY_SELECTOR", table)
    assert selector_word("0x11223300") is None
    assert selector_word("0x112233") == SelectorWord(0x112233, RIGHT_ALIGNED_OFFSET)
    # One more zero byte keeps both readings, one byte further from the end.
    assert selector_word("0x1122330000") is None


# --- Calls that are reported -------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "line", "pattern"),
    [
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore(m, {ERC2612_MID})\n"
            "mstore(add(m, 0x54), x)\n"
            "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n",
            8,
            ERC20_PERMIT_PATTERN,
            id="erc2612-12-bytes-into-the-word",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore(m, {DAI_MID})\n"
            "let ok := call(gas(), token, 0, add(m, 0x10), 0x104, codesize(), 0x00)\n",
            7,
            ERC20_PERMIT_PATTERN,
            id="dai-12-bytes-into-the-word",
        ),
        pytest.param(
            f"mstore(0x0c, {ERC1271_MID})\n"
            "let ok := staticcall(gas(), signer, 0x1c, 0x44, 0x00, 0x20)\n",
            6,
            ERC1271_PATTERN,
            id="literal-pointers",
        ),
        pytest.param(
            f"mstore(12, {ERC1271_MID})\n"
            "let ok := staticcall(gas(), signer, 28, 0x44, 0x00, 0x20)\n",
            6,
            ERC1271_PATTERN,
            id="decimal-pointers",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore(m, {ERC1271_MID})\n"
            "let ok := staticcall(gas(), signer, add(0x10, m), 0x44, 0x00, 0x20)\n",
            7,
            ERC1271_PATTERN,
            id="add-with-the-literal-first",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore(m, {ERC1271_MID})\n"
            "let ok := staticcall(gas(), signer, add(m, 16), 0x44, 0x00, 0x20)\n",
            7,
            ERC1271_PATTERN,
            id="add-with-a-decimal-literal",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore( m , {ERC1271_MID} )\n"
            "let ok := staticcall(gas(), signer, add( m , 0x10 ), 0x44, 0x00, 0x20)\n",
            7,
            ERC1271_PATTERN,
            id="spacing",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(add(m, 0x04), 0x1626ba7e)\n"
            "let ok := staticcall(gas(), signer, add(m, 0x20), 0x44, 0x00, 0x20)\n",
            7,
            ERC1271_PATTERN,
            id="store-pointer-has-its-own-offset",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(add(m, 0x04), 0x1626ba7e)\n"
            "let ok := staticcall(gas(), signer, add(add(m, 0x04), 28), 0x44, 0x00, 0x20)\n",
            7,
            ERC1271_PATTERN,
            id="nested-add",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(add(m, 0x20), shl(224, 0x1626ba7e))\n"
            "let ok := staticcall(gas(), signer, add(0x20, m), 0x44, 0x00, 0x20)\n",
            7,
            ERC1271_PATTERN,
            id="same-position-written-two-ways",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(96, 0xd505accf))\n"
            "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n",
            7,
            ERC20_PERMIT_PATTERN,
            id="shifted-by-12-bytes",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"let word := {ERC2612_MID}\n"
            "mstore(m, word)\n"
            "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n",
            8,
            ERC20_PERMIT_PATTERN,
            id="yul-variable",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore(m, {ERC2612_MID})\n"
            "mstore(add(m, 0x14), x)\n"
            "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n",
            8,
            ERC20_PERMIT_PATTERN,
            id="later-store-starts-right-after-the-selector",
        ),
        pytest.param(
            f"mstore(0x20, {ERC2612_MID})\n"
            "mstore(0x10, x)\n"
            "let ok := call(gas(), token, 0, 0x30, 0xe4, codesize(), 0x00)\n",
            7,
            ERC20_PERMIT_PATTERN,
            id="later-store-ends-right-before-the-selector",
        ),
        pytest.param(
            "mstore(0x14, x)\n"
            f"mstore(0x00, {ERC2612_MID})\n"
            "let ok := call(gas(), token, 0, 0x10, 0xe4, codesize(), 0x00)\n",
            7,
            ERC20_PERMIT_PATTERN,
            id="selector-stored-last",
        ),
    ],
)
def test_a_call_that_starts_at_the_stored_selector_is_reported(
    body: str, line: int, pattern: str
) -> None:
    assert _find(_function(body)) == [(line, pattern)]


@pytest.mark.parametrize("offset", range(29))
def test_every_offset_is_matched_by_a_call_at_that_offset(offset: int) -> None:
    body = (
        "let m := mload(0x40)\n"
        f"mstore(m, {_shifted(ERC1271_SELECTOR, offset)})\n"
        f"let ok := staticcall(gas(), signer, add(m, {offset}), 0x44, 0x00, 0x20)\n"
    )
    assert _find(_function(body)) == [(7, ERC1271_PATTERN)]


@pytest.mark.parametrize("function", SIGNATURE_FUNCTIONS, ids=lambda f: f.signature[:40])
def test_every_tracked_selector_is_found_12_bytes_into_the_word(function: object) -> None:
    value = function.selector  # type: ignore[attr-defined]
    body = (
        "let m := mload(0x40)\n"
        f"mstore(m, {_shifted(value, 16)})\n"
        "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == [(7, PATTERN_BY_SELECTOR[value])]


@pytest.mark.parametrize(
    ("declaration", "pointer"),
    [
        (f"uint256 constant WORD = {ERC2612_MID};", "add(m, 0x10)"),
        (f"uint128 constant WORD = {ERC2612_MID};", "add(m, 0x10)"),
        (f"bytes16 constant WORD = {ERC2612_MID};", "m"),
        ("bytes8 constant WORD = 0x00000000d505accf;", "add(m, 0x04)"),
        ("bytes32 constant WORD = 0x" + "00" * 28 + "d505accf;", "add(m, 0x1c)"),
        ("bytes4 constant WORD = 0xd505accf;", "m"),
        ("uint32 constant WORD = 0xd505accf;", "add(m, 0x1c)"),
        ("bytes32 constant WORD = bytes32(uint256(0xd505accf00));", "add(m, 0x1b)"),
    ],
)
def test_a_declared_constant_is_placed_by_its_type(declaration: str, pointer: str) -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, WORD)\n"
        f"let ok := call(gas(), token, 0, {pointer}, 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body, members=declaration)) == [(7, ERC20_PERMIT_PATTERN)]


@pytest.mark.parametrize(
    ("declaration", "pointer"),
    [
        (f"bytes16 constant WORD = {ERC2612_MID};", "add(m, 0x10)"),
        (f"uint256 constant WORD = {ERC2612_MID};", "m"),
        ("bytes8 constant WORD = 0x00000000d505accf;", "m"),
        ("bytes4 constant WORD = 0xd505accf00;", "m"),
        ("bytes33 constant WORD = 0xd505accf;", "m"),
        ("bytes0 constant WORD = 0xd505accf;", "m"),
        ("bytes33 constant WORD = 0xd505accf;", "add(m, 0x1c)"),
    ],
)
def test_a_declared_constant_at_the_wrong_position_is_not_reported(
    declaration: str, pointer: str
) -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, WORD)\n"
        f"let ok := call(gas(), token, 0, {pointer}, 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body, members=declaration)) == []


def test_an_imported_constant_can_hold_a_selector_mid_word() -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, WORD)\n"
        "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n"
    )
    prepared = prepare_source_for_scan(_function(body))
    imported = f"uint256 constant WORD = {ERC2612_MID};\n"
    assert find_assembly_selector_calls(prepared) == []
    assert find_assembly_selector_calls(prepared, imported) == [(6, ERC20_PERMIT_PATTERN)]


# --- Calls that are not reported ---------------------------------------------------


@pytest.mark.parametrize(
    "pointer",
    [
        "m",
        "add(m, 0)",
        "add(m, 0x0c)",
        "add(m, 0x0f)",
        "add(m, 0x11)",
        "add(m, 0x14)",
        "add(m, 0x1c)",
        "add(m, 0x20)",
        "add(m, 0x30)",
        "add(p, 0x10)",
        "add(m, x)",
        "add(add(m, x), 0x10)",
        "sub(m, 0x10)",
        "mload(add(m, 0x10))",
        "0x10",
        "add(0x10, 0x10)",
    ],
)
def test_input_that_does_not_start_at_the_selector_is_not_reported(pointer: str) -> None:
    body = (
        "let m := mload(0x40)\n"
        "let p := mload(0x60)\n"
        f"mstore(m, {ERC2612_MID})\n"
        f"let ok := call(gas(), token, 0, {pointer}, 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == []


@pytest.mark.parametrize(
    "later_store",
    [
        "mstore(m, x)",
        "mstore(add(m, 0x01), x)",
        "mstore(add(m, 0x0d), x)",
        "mstore(add(m, 0x10), x)",
        "mstore(add(m, 0x13), x)",
        "mstore(add(0x13, m), x)",
        "mstore(m, 0x36c78516000000000000000000000000)",
        f"mstore(m, {ERC2612_MID[:-2]})",
    ],
)
def test_a_later_store_over_the_selector_bytes_cancels_it(later_store: str) -> None:
    body = (
        "let m := mload(0x40)\n"
        f"mstore(m, {ERC2612_MID})\n"
        f"{later_store}\n"
        "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == []


@pytest.mark.parametrize("pointer", ["0x11", "0x2f", "0x30", "0x33"])
def test_a_later_store_at_a_literal_address_over_the_selector_cancels_it(pointer: str) -> None:
    body = (
        f"mstore(0x20, {ERC2612_MID})\n"
        f"mstore({pointer}, x)\n"
        "let ok := call(gas(), token, 0, 0x30, 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == []


@pytest.mark.parametrize(
    "other_store",
    [
        "mstore(add(m, 0x14), x)",
        "mstore(add(m, 0x34), x)",
        "mstore(add(p, 0x10), x)",
        "mstore(add(m, x), x)",
        "mstore(0x10, x)",
        "mstore8(add(m, 0x10), x)",
    ],
)
def test_a_later_store_elsewhere_does_not_cancel_it(other_store: str) -> None:
    body = (
        "let m := mload(0x40)\n"
        "let p := mload(0x60)\n"
        f"mstore(m, {ERC2612_MID})\n"
        f"{other_store}\n"
        "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == [(9, ERC20_PERMIT_PATTERN)]


def test_the_latest_store_over_the_position_decides() -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, 0x36c78516000000000000000000000000)\n"
        f"mstore(m, {DAI_MID})\n"
        "let first := call(gas(), token, 0, add(m, 0x10), 0x104, codesize(), 0x00)\n"
        "mstore(m, 0x36c78516000000000000000000000000)\n"
        "let second := call(gas(), token, 0, add(m, 0x10), 0x84, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == [(8, ERC20_PERMIT_PATTERN)]


def test_a_store_after_the_call_is_not_counted() -> None:
    body = (
        "let m := mload(0x40)\n"
        "let ok := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n"
        f"mstore(m, {ERC2612_MID})\n"
    )
    assert _find(_function(body)) == []


def test_two_token_permits_in_one_block_are_each_reported() -> None:
    """The shape of a native-permit fallback: DAI in one branch, ERC-2612 after it."""
    body = (
        "let m := mload(0x40)\n"
        "if eq(x, 1) {\n"
        f"    mstore(m, {DAI_MID})\n"
        "    let ok := call(gas(), token, 0, add(m, 0x10), 0x104, codesize(), 0x00)\n"
        "}\n"
        f"mstore(m, {ERC2612_MID})\n"
        "mstore(add(m, 0x54), x)\n"
        "let ok2 := call(gas(), token, 0, add(m, 0x10), 0xe4, codesize(), 0x00)\n"
    )
    assert _find(_function(body)) == [(8, ERC20_PERMIT_PATTERN), (12, ERC20_PERMIT_PATTERN)]


# --- The tracked files that showed the gaps ---------------------------------------


def _tracked(pattern: str) -> Path:
    (path,) = (REPO_ROOT / "corpus" / "sources").glob(pattern)
    return path


def _scan(path: Path) -> list[tuple[int, str]]:
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def test_solady_safe_transfer_lib_reports_both_native_permits() -> None:
    path = _tracked("solady/*/SafeTransferLib.sol")
    lines = path.read_text(encoding="utf-8").splitlines()
    permits = [line for line, pattern in _scan(path) if pattern == ERC20_PERMIT_PATTERN]
    assert len(permits) == 2
    for line in permits:
        assert "call(gas(), token, 0, add(m, 0x10)," in lines[line - 1]


def test_hyperlane_stake_registry_reports_the_upgradeable_signature_check() -> None:
    path = _tracked("hyperlane-monorepo/*/ECDSAStakeRegistry.sol")
    lines = path.read_text(encoding="utf-8").splitlines()
    ((line, pattern),) = _scan(path)
    assert pattern == "SignatureChecker."
    assert ".isValidSignatureNow(" in lines[line - 1]
    assert "using SignatureCheckerUpgradeable for address;" in path.read_text(encoding="utf-8")
