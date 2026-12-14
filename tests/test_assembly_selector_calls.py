"""Signature calls written in assembly are reported when the selector is stored before the call."""

from __future__ import annotations

from pathlib import Path

import pytest

from llm.classifier import map_matched_pattern_to_primitive
from pipeline.audit import build_scan_only_report
from scanner.assembly import YulCall, assembly_blocks, yul_calls
from scanner.assembly_selector_calls import (
    ERC1271_SELECTOR,
    LEFT_ALIGNED_OFFSET,
    RIGHT_ALIGNED_OFFSET,
    SelectorWord,
    find_assembly_selector_calls,
    selector_word,
)
from scanner.citation_guardrails import validate_finding_against_source
from scanner.signature_functions import (
    ERC1271_PATTERN,
    PATTERN_BY_SELECTOR,
    PATTERN_BY_SIGNATURE,
    SIGNATURE_FUNCTIONS,
    pattern_for_signature,
)
from scanner.sink_scanner import prepare_source_for_scan, scan_solidity_file
from schemas.audit_schema import PrimitiveType
from tests.keccak import keccak256, selector

LEFT_WORD = "0x1626ba7e" + "00" * 28


def _scan(tmp_path: Path, source: str) -> list[tuple[int, str]]:
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def _find(source: str) -> list[tuple[int, str]]:
    """1-based lines of assembly ERC-1271 calls in ``source``."""
    return [
        (line + 1, pattern)
        for line, pattern in find_assembly_selector_calls(prepare_source_for_scan(source))
    ]


def _function(assembly_body: str, *, before: str = "", members: str = "") -> str:
    """Wrap an assembly body in a contract; the body starts on line 6."""
    return (
        "contract C {\n"
        f"    {members}\n"
        "    function check(address signer, bytes32 hash) internal view returns (bool ok) {\n"
        f"        {before}\n"
        "        assembly {\n"
        f"{assembly_body}"
        "        }\n"
        "    }\n"
        "}\n"
    )


# --- Calls that are reported -------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "line"),
    [
        pytest.param(
            "let m := mload(0x40)\n"
            "let f := shl(224, 0x1626ba7e)\n"
            "mstore(m, f)\n"
            "mstore(add(m, 0x04), hash)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            10,
            id="left-aligned-let-variable",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            8,
            id="left-aligned-inline-shift",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(0xe0, 0x1626BA7E))\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            8,
            id="hex-shift-and-upper-case-selector",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            f"mstore(m, {LEFT_WORD})\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            8,
            id="left-aligned-32-byte-literal",
        ),
        pytest.param(
            "mstore(0x00, 0x1626ba7e)\n"
            "mstore(0x20, hash)\n"
            "ok := staticcall(gas(), signer, 0x1c, 0x44, 0x00, 0x20)\n",
            8,
            id="right-aligned-at-scratch-space",
        ),
        pytest.param(
            "mstore(0, 0x1626ba7e)\nok := staticcall(gas(), signer, 28, 0x44, 0, 0x20)\n",
            7,
            id="right-aligned-decimal-pointers",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, 0x1626ba7e)\n"
            "ok := staticcall(gas(), signer, add(m, 0x1c), 0x44, 0x00, 0x20)\n",
            8,
            id="right-aligned-add-pointer",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "let sel := 0x1626ba7e\n"
            "mstore(m, sel)\n"
            "ok := staticcall(gas(), signer, add(28, m), 0x44, 0x00, 0x20)\n",
            9,
            id="right-aligned-let-variable-add-reversed",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "ok := call(gas(), signer, 0, m, 0x64, 0x00, 0x20)\n",
            8,
            id="call-with-value-argument",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore( m , shl( 224 , 0x1626ba7e ) )\n"
            "ok := staticcall(\n"
            "    gas(),\n"
            "    signer,\n"
            "    m,\n"
            "    0x64,\n"
            "    0x00,\n"
            "    0x20\n"
            ")\n",
            8,
            id="call-split-over-lines-cites-the-keyword-line",
        ),
        pytest.param(
            "function ask(signer_, hash_) -> valid_ {\n"
            "    let m_ := mload(0x40)\n"
            "    let f_ := shl(224, 0x1626ba7e)\n"
            "    mstore(m_, f_)\n"
            "    valid_ := staticcall(gas(), signer_, m_, 0x64, 0x00, 0x20)\n"
            "}\n"
            "ok := ask(signer, hash)\n",
            10,
            id="inside-a-yul-function",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "let recovered := mload(staticcall(gas(), 4, hash, 0x20, add(m, 0x44), 0x20))\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            9,
            id="other-call-between-store-and-call",
        ),
    ],
)
def test_selector_stored_before_a_call_is_reported(tmp_path: Path, body: str, line: int) -> None:
    assert _scan(tmp_path, _function(body)) == [(line, "isValidSignature")]


def test_solidity_selector_variable_used_in_assembly_is_reported(tmp_path: Path) -> None:
    source = _function(
        "let ptr := mload(0x40)\n"
        "mstore(ptr, selector)\n"
        "mstore(add(ptr, 0x04), hash)\n"
        "if staticcall(gas(), signer, ptr, 0x64, 0, 0x20) {\n"
        "    ok := eq(selector, mload(0))\n"
        "}\n",
        before="bytes4 selector = IERC1271.isValidSignature.selector;",
    )
    assert _scan(tmp_path, source) == [(9, "isValidSignature")]


@pytest.mark.parametrize(
    ("declaration", "pointer"),
    [
        ("bytes4 private constant MAGIC = 0x1626ba7e;", "m"),
        ("bytes4 internal constant MAGIC = bytes4(0x1626ba7e);", "m"),
        (f"bytes32 constant MAGIC = {LEFT_WORD};", "m"),
        ("uint256 private constant MAGIC = 0x1626ba7e;", "add(m, 0x1c)"),
        (f"uint256 constant MAGIC = {LEFT_WORD};", "m"),
        ("bytes4 constant MAGIC = IERC1271.isValidSignature.selector;", "m"),
        ("bytes4 constant MAGIC = interfaces.IERC1271.isValidSignature.selector;", "m"),
    ],
)
def test_selector_constant_declared_in_the_file_is_resolved(
    tmp_path: Path, declaration: str, pointer: str
) -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, MAGIC)\n"
        f"ok := staticcall(gas(), signer, {pointer}, 0x64, 0x00, 0x20)\n"
    )
    assert _scan(tmp_path, _function(body, members=declaration)) == [(8, "isValidSignature")]


def test_selector_constant_declared_below_its_use_is_resolved(tmp_path: Path) -> None:
    source = (
        "contract C {\n"
        "    function check(address signer) internal view returns (bool ok) {\n"
        "        assembly {\n"
        "            mstore(0x00, MAGIC)\n"
        "            ok := staticcall(gas(), signer, 0x00, 0x64, 0x00, 0x20)\n"
        "        }\n"
        "    }\n"
        "    bytes4 private constant MAGIC = 0x1626ba7e;\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == [(5, "isValidSignature")]


def test_each_call_in_a_file_is_reported_once(tmp_path: Path) -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, shl(224, 0x1626ba7e))\n"
        "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n"
        "ok := and(ok, staticcall(gas(), signer, m, 0x64, 0x00, 0x20))\n"
    )
    assert _scan(tmp_path, _function(body)) == [(8, "isValidSignature"), (9, "isValidSignature")]


def test_two_calls_on_one_line_are_reported_once(tmp_path: Path) -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(m, shl(224, 0x1626ba7e))\n"
        "ok := and(staticcall(gas(), signer, m, 4, 0, 32), "
        "staticcall(gas(), signer, m, 4, 0, 32))\n"
    )
    assert _scan(tmp_path, _function(body)) == [(8, "isValidSignature")]


def test_ecrecover_and_erc1271_in_one_block_are_both_reported(tmp_path: Path) -> None:
    body = (
        "let m := mload(0x40)\n"
        "mstore(0x00, hash)\n"
        "let recovered := mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20))\n"
        "mstore(m, shl(224, 0x1626ba7e))\n"
        "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n"
    )
    assert _scan(tmp_path, _function(body)) == [(8, "0x01"), (10, "isValidSignature")]


# --- Code that is not reported -----------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, hash)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n"
            "ok := and(ok, eq(mload(0x00), shl(224, 0x1626ba7e)))\n",
            id="selector-only-compared-with-the-return-value",
        ),
        pytest.param(
            "mstore(0x00, shl(224, 0x1626ba7e))\nreturn(0x00, 0x20)\n",
            id="implementation-returns-the-magic-value",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n",
            id="selector-stored-after-the-call",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "mstore(m, hash)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="selector-overwritten-before-the-call",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "let other := add(m, 0x80)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "ok := staticcall(gas(), signer, other, 0x64, 0x00, 0x20)\n",
            id="call-input-starts-at-another-pointer",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x150b7a02))\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="another-selector",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(96, 0x1626ba7e))\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="selector-shifted-by-the-wrong-amount",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, 0x1626ba7e)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="right-aligned-selector-but-input-starts-at-the-word",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "ok := staticcall(gas(), signer, add(m, 0x1c), 0x64, 0x00, 0x20)\n",
            id="left-aligned-selector-but-input-starts-28-bytes-in",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "ok := delegatecall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="delegatecall",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e))\n"
            "ok := staticcall(gas(), signer, m, 0x64)\n",
            id="call-with-too-few-arguments",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "// mstore(m, shl(224, 0x1626ba7e))\n"
            "/* mstore(m, shl(224, 0x1626ba7e)) */\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="store-only-in-comments",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, UNKNOWN_SELECTOR)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n",
            id="constant-that-the-file-does-not-define",
        ),
        pytest.param(
            "let m := mload(0x40)\n"
            "mstore(m, shl(224, 0x1626ba7e)\n"
            "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20\n",
            id="brackets-never-close",
        ),
    ],
)
def test_other_uses_of_the_selector_are_not_reported(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _function(body)) == []


def test_selector_constant_alone_is_not_reported(tmp_path: Path) -> None:
    source = (
        "contract C {\n"
        "    bytes4 internal constant MAGIC = 0x1626ba7e;\n"
        "    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) {\n"
        "        return MAGIC;\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_selector_stored_in_another_assembly_block_is_not_reported(tmp_path: Path) -> None:
    source = (
        "contract C {\n"
        "    function a() internal pure {\n"
        "        assembly {\n"
        "            mstore(0x00, shl(224, 0x1626ba7e))\n"
        "        }\n"
        "    }\n"
        "    function b(address target) internal view returns (bool ok) {\n"
        "        assembly {\n"
        "            ok := staticcall(gas(), target, 0x00, 0x64, 0x00, 0x20)\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_selector_stored_outside_assembly_is_not_reported() -> None:
    source = (
        "contract C {\n"
        "    function a(address target) internal view {\n"
        "        mstore(0x00, shl(224, 0x1626ba7e));\n"
        "        staticcall(gas(), target, 0x00, 0x64, 0x00, 0x20);\n"
        "    }\n"
        "}\n"
    )
    assert _find(source) == []


def test_a_name_resolves_to_its_nearest_declaration_above() -> None:
    """Regression guard: ``selector`` often names a different selector in another function."""
    source = (
        "contract C {\n"
        "    function a(address token) internal returns (bool ok) {\n"
        "        bytes4 selector = IERC20.transfer.selector;\n"
        "        assembly {\n"
        "            mstore(0x00, selector)\n"
        "            ok := call(gas(), token, 0, 0x00, 0x44, 0x00, 0x20)\n"
        "        }\n"
        "    }\n"
        "    function b(address signer) internal view returns (bool ok) {\n"
        "        bytes4 selector = IERC1271.isValidSignature.selector;\n"
        "        assembly {\n"
        "            mstore(0x00, selector)\n"
        "            ok := staticcall(gas(), signer, 0x00, 0x64, 0x00, 0x20)\n"
        "        }\n"
        "    }\n"
        "    function c(address token) internal returns (bool ok) {\n"
        "        bytes4 selector = 0xa9059cbb;\n"
        "        assembly {\n"
        "            mstore(0x00, selector)\n"
        "            ok := call(gas(), token, 0, 0x00, 0x44, 0x00, 0x20)\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert _find(source) == [(13, "isValidSignature")]


def test_a_uint_variable_set_to_the_selector_member_is_not_resolved() -> None:
    source = _function(
        "mstore(0x00, word)\nok := staticcall(gas(), signer, 0x00, 0x64, 0x00, 0x20)\n",
        before="uint256 word = uint256(uint32(IERC1271.isValidSignature.selector));",
    )
    assert _find(source) == []


def test_source_without_assembly_has_no_assembly_calls() -> None:
    source = "contract C { function f(address s) external { s.staticcall(hex'1626ba7e'); } }\n"
    assert _find(source) == []
    assert _find("") == []


# --- Selector literals -------------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("0x1626ba7e", RIGHT_ALIGNED_OFFSET),
        ("0x1626BA7E", RIGHT_ALIGNED_OFFSET),
        ("0x000000001626ba7e", RIGHT_ALIGNED_OFFSET),
        (" ( 0x1626ba7e ) ", RIGHT_ALIGNED_OFFSET),
        (str(ERC1271_SELECTOR), RIGHT_ALIGNED_OFFSET),
        (LEFT_WORD, LEFT_ALIGNED_OFFSET),
        ("shl(224, 0x1626ba7e)", LEFT_ALIGNED_OFFSET),
        ("shl(0xe0,0x1626ba7e)", LEFT_ALIGNED_OFFSET),
        ("shl( 224 , ( 0x1626ba7e ) )", LEFT_ALIGNED_OFFSET),
        ("shl(224, 0x150b7a02)", None),
        ("shl(225, 0x1626ba7e)", None),
        ("shl(0x1626ba7e, 224)", None),
        ("shl(224, 0x1626ba7e, 0)", None),
        ("shr(224, 0x1626ba7e)", None),
        ("0x1626ba7e00", RIGHT_ALIGNED_OFFSET - 1),
        ("0x1626ba7e01", None),
        ("0x1626ba7", None),
        ("0", None),
        ("", None),
        ("selector", None),
        ("shl(224, selector)", None),
        ("shl(224, 0x1626ba7e", None),
    ],
)
def test_selector_word_for_the_erc1271_selector(expression: str, expected: int | None) -> None:
    word = selector_word(expression)
    if expected is None:
        assert word is None
    else:
        assert word == SelectorWord(ERC1271_SELECTOR, expected)


@pytest.mark.parametrize("function", SIGNATURE_FUNCTIONS, ids=lambda f: f.signature[:40])
def test_selector_word_reads_every_tracked_selector(function: object) -> None:
    value = function.selector  # type: ignore[attr-defined]
    assert selector_word(hex(value)) == SelectorWord(value, RIGHT_ALIGNED_OFFSET)
    assert selector_word(f"shl(224, {hex(value)})") == SelectorWord(value, LEFT_ALIGNED_OFFSET)
    assert selector_word(hex(value << 224)) == SelectorWord(value, LEFT_ALIGNED_OFFSET)


@pytest.mark.parametrize("expression", ["0xa9059cbb", "shl(224, 0xa9059cbb)", "0x23b872dd"])
def test_selector_word_ignores_untracked_selectors(expression: str) -> None:
    assert selector_word(expression) is None


def test_selector_constant_matches_the_function_signature() -> None:
    assert ERC1271_SELECTOR == selector("isValidSignature(bytes32,bytes)") == 0x1626BA7E
    assert PATTERN_BY_SELECTOR[ERC1271_SELECTOR] == ERC1271_PATTERN == "isValidSignature"
    assert map_matched_pattern_to_primitive(ERC1271_PATTERN) is PrimitiveType.ERC1271


# --- The selector table ------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "digest"),
    [
        (b"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        (b"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
    ],
)
def test_keccak_helper_matches_known_digests(data: bytes, digest: str) -> None:
    assert keccak256(data).hex() == digest


def test_keccak_helper_handles_input_longer_than_one_block() -> None:
    assert len(keccak256(b"a" * 135)) == 32
    assert keccak256(b"a" * 136) != keccak256(b"a" * 137)
    assert selector("transfer(address,uint256)") == 0xA9059CBB


@pytest.mark.parametrize("function", SIGNATURE_FUNCTIONS, ids=lambda f: f.signature[:40])
def test_every_listed_selector_is_the_hash_of_its_signature(function: object) -> None:
    assert selector(function.signature) == function.selector  # type: ignore[attr-defined]
    assert map_matched_pattern_to_primitive(function.pattern)  # type: ignore[attr-defined]


def test_selector_table_has_no_duplicates_and_covers_each_pattern() -> None:
    assert len(PATTERN_BY_SELECTOR) == len(SIGNATURE_FUNCTIONS) == len(PATTERN_BY_SIGNATURE)
    assert set(PATTERN_BY_SELECTOR.values()) == {
        "isValidSignature",
        "permit",
        "ERC721.permit",
        "Permit2.",
        "validateUserOp",
        "validatePaymasterUserOp",
        "validateSignatures",
    }


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("isValidSignature(bytes32,bytes)", "isValidSignature"),
        (" isValidSignature( bytes32 , bytes ) ", "isValidSignature"),
        ("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", "permit"),
        ("permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)", "permit"),
        ("permit(address,uint256,uint256,uint8,bytes32,bytes32)", "ERC721.permit"),
        ("isValidSignature(bytes32,bytes memory)", None),
        ("isValidSignature(bytes,bytes)", None),
        ("isValidSignature", None),
        ("permit(address,address,uint256)", None),
        ("transfer(address,uint256)", None),
        ("", None),
    ],
)
def test_pattern_for_signature(text: str, expected: str | None) -> None:
    assert pattern_for_signature(text) == expected


# --- Other selectors in assembly ---------------------------------------------------


@pytest.mark.parametrize(
    ("selector_literal", "pattern", "primitive"),
    [
        ("0xd505accf", "permit", PrimitiveType.ERC2612_PERMIT),
        ("0x8fcbaf0c", "permit", PrimitiveType.ERC2612_PERMIT),
        ("0x7ac2ff7b", "ERC721.permit", PrimitiveType.ERC721_PERMIT),
        ("0x2b67b570", "Permit2.", PrimitiveType.PERMIT2),
        ("0x2a2d80d1", "Permit2.", PrimitiveType.PERMIT2),
        ("0x30f28b7a", "Permit2.", PrimitiveType.PERMIT2),
        ("0xedd9444b", "Permit2.", PrimitiveType.PERMIT2),
        ("0x137c29fe", "Permit2.", PrimitiveType.PERMIT2),
        ("0xfe8ec1a7", "Permit2.", PrimitiveType.PERMIT2),
    ],
)
def test_permit_selectors_stored_before_a_call_are_reported(
    tmp_path: Path, selector_literal: str, pattern: str, primitive: PrimitiveType
) -> None:
    body = (
        "let ptr := mload(0x40)\n"
        f"mstore(ptr, {selector_literal})\n"
        "mstore(add(0x20, ptr), hash)\n"
        "if iszero(call(gas(), signer, 0x00, add(0x1c, ptr), 0x124, 0x00, 0x00)) {\n"
        "    revert(0x00, 0x00)\n"
        "}\n"
    )
    assert _scan(tmp_path, _function(body)) == [(9, pattern)]
    assert map_matched_pattern_to_primitive(pattern) is primitive


def test_two_selectors_in_one_block_are_each_reported(tmp_path: Path) -> None:
    body = (
        "mstore(0x00, 0xd505accf)\n"
        "pop(call(gas(), signer, 0, 0x1c, 0xe4, 0x00, 0x00))\n"
        "mstore(0x00, 0x8fcbaf0c)\n"
        "pop(call(gas(), signer, 0, 0x1c, 0x104, 0x00, 0x00))\n"
        "mstore(0x00, 0x30f28b7a)\n"
        "pop(call(gas(), signer, 0, 0x1c, 0x104, 0x00, 0x00))\n"
    )
    assert _scan(tmp_path, _function(body)) == [(7, "permit"), (9, "permit"), (11, "Permit2.")]


def test_a_permit_selector_member_is_not_resolved() -> None:
    """Several permit functions share the name, so the selector is unknown."""
    source = _function(
        "mstore(0x00, sel)\nok := call(gas(), signer, 0, 0x00, 0xe4, 0x00, 0x00)\n",
        before="bytes4 sel = IERC20Permit.permit.selector;",
    )
    assert _find(source) == []


# --- Assembly helpers --------------------------------------------------------------


def test_assembly_blocks_cover_plain_and_annotated_blocks() -> None:
    source = (
        'function f() { assembly { let a := 1 } assembly ("memory-safe") { let b := 2 } '
        'assembly "evmasm" { let c := 3 } }'
    )
    bodies = [source[start : end + 1] for start, end in assembly_blocks(source)]
    assert bodies == ["{ let a := 1 }", "{ let b := 2 }", "{ let c := 3 }"]


def test_assembly_block_that_never_closes_runs_to_the_end() -> None:
    source = "assembly { let a := 1"
    assert assembly_blocks(source) == [(9, len(source))]
    assert assembly_blocks("contract C {}") == []


def test_yul_calls_report_keyword_offset_and_arguments() -> None:
    source = (
        "assembly { ok := staticcall(gas(), 1, 0, add(a, b), 0, 32) "
        "pop(call(g, t, 0, 0, 0, 0, 0)) }"
    )
    (start, end) = assembly_blocks(source)[0]
    calls = list(yul_calls(source, start, end))
    assert calls == [
        YulCall(
            offset=source.index("staticcall"),
            keyword="staticcall",
            arguments=("gas()", " 1", " 0", " add(a, b)", " 0", " 32"),
        ),
        YulCall(
            offset=source.index("call(g, t"),
            keyword="call",
            arguments=("g", " t", " 0", " 0", " 0", " 0", " 0"),
        ),
    ]


def test_yul_calls_skip_member_calls_and_unclosed_calls() -> None:
    source = "assembly { x.call(a) my_call(b) staticcall(gas(), 1"
    (start, end) = assembly_blocks(source)[0]
    assert end == len(source)
    assert list(yul_calls(source, start, end)) == []


def test_yul_calls_stay_inside_the_given_range() -> None:
    source = "assembly { pop(staticcall(1, 2, 3, 4, 5, 6)) } staticcall(1, 2, 3, 4, 5, 6)"
    (start, end) = assembly_blocks(source)[0]
    assert [call.keyword for call in yul_calls(source, start, end)] == ["staticcall"]


# --- Reports -----------------------------------------------------------------------


def test_assembly_finding_is_an_erc1271_finding_with_a_valid_citation(tmp_path: Path) -> None:
    source = _function(
        "let m := mload(0x40)\n"
        "mstore(m, shl(224, 0x1626ba7e))\n"
        "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)\n"
    )
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    report = build_scan_only_report(scan_solidity_file(str(path)))
    assert [finding.primitive_type for finding in report.findings] == [PrimitiveType.ERC1271]
    finding = report.findings[0]
    assert finding.line_number == 8
    assert finding.sink_line == "ok := staticcall(gas(), signer, m, 0x64, 0x00, 0x20)"
    assert validate_finding_against_source(finding, source).is_valid


def test_solidity_and_assembly_forms_on_one_line_are_reported_once(tmp_path: Path) -> None:
    source = (
        "contract C {\n"
        "    function f(address s, bytes32 h, bytes memory sig) external view returns (bool ok) {\n"
        "        IERC1271(s).isValidSignature(h, sig); assembly { mstore(0, shl(224, 0x1626ba7e))"
        " ok := staticcall(gas(), s, 0, 0x64, 0, 0x20) }\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == [(3, "isValidSignature")]
