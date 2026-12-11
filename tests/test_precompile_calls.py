"""Precompile sinks are decided by the call target, in any notation, and nothing else."""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner.precompile_calls import (
    TRACKED_PRECOMPILES,
    canonical_address,
    find_precompile_calls,
    parse_address_value,
)
from scanner.sink_scanner import prepare_source_for_scan, scan_solidity_file


def _scan(tmp_path: Path, source: str) -> list[tuple[int, str]]:
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def _assembly(body: str) -> str:
    return (
        "contract A {\n"
        "    function f(address target, bytes memory data) external returns (bool ok) {\n"
        "        assembly {\n"
        f"            {body}\n"
        "        }\n"
        "    }\n"
        "}\n"
    )


def _solidity(body: str, *, members: str = "") -> str:
    return (
        "contract A {\n"
        f"    {members}\n"
        "    function f(address target, bytes memory data) external returns (bool ok) {\n"
        f"        {body}\n"
        "    }\n"
        "}\n"
    )


# --- Forms the previous same-line hex rule missed ----------------------------------


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("ok := staticcall(gas(), 1, 0x00, 0x80, 0x40, 0x20)", "0x01"),
        ("ok := staticcall(gas(), 5, 0x00, 0xc0, 0x00, 0x20)", "0x05"),
        ("ok := staticcall(sub(gas(), 2000), 6, 0x00, 0x80, 0x00, 0x40)", "0x06"),
        ("ok := staticcall(sub(gas(), 2000), 7, 0x00, 0x60, 0x00, 0x40)", "0x07"),
        ("ok := staticcall(sub(gas(), 2000), 8, 0x00, mul(12, 0x20), 0x00, 0x20)", "0x08"),
        ("ok := staticcall(gas(), 11, 0x00, 0x100, 0x00, 0x80)", "0x0b"),
        ("ok := staticcall(gas(), 17, 0x00, 0x80, 0x00, 0x100)", "0x11"),
        ("ok := staticcall(gas(), 256, 0x00, 0xa0, 0x00, 0x20)", "0x100"),
        ("ok := call(gas(), 8, 0, 0x00, 0xc0, 0x00, 0x20)", "0x08"),
        ("ok := delegatecall(gas(), 0x05, 0x00, 0xc0, 0x00, 0x20)", "0x05"),
        ("ok := callcode(gas(), 0x06, 0, 0x00, 0x80, 0x00, 0x40)", "0x06"),
        ("pop(staticcall(gas(), 1, 0x00, 0x80, 0x40, 0x20))", "0x01"),
    ],
)
def test_assembly_call_with_precompile_target(tmp_path: Path, call: str, expected: str) -> None:
    assert _scan(tmp_path, _assembly(call)) == [(4, expected)]


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("(ok, ) = address(1).staticcall(data);", "0x01"),
        ("(ok, ) = address(0x01).staticcall(data);", "0x01"),
        ("(ok, ) = address(uint160(8)).staticcall(data);", "0x08"),
        ("(ok, ) = address(uint160(0x100)).staticcall(data);", "0x100"),
        ("(ok, ) = payable(address(5)).call(data);", "0x05"),
        ("(ok, ) = payable(address(5)).call{gas: 5000}(data);", "0x05"),
        ("(ok, ) = address(0x0B).staticcall(data);", "0x0b"),
        ("(ok, ) = address(6).delegatecall(data);", "0x06"),
        ("(ok, ) = address( 0x08 ) . staticcall (data);", "0x08"),
    ],
)
def test_solidity_call_with_precompile_receiver(tmp_path: Path, call: str, expected: str) -> None:
    assert _scan(tmp_path, _solidity(call)) == [(4, expected)]


@pytest.mark.parametrize(
    ("declaration", "expected"),
    [
        ("address constant PAIRING = address(8);", "0x08"),
        ("address private constant PAIRING = address(0x100);", "0x100"),
        ("address internal constant PAIRING = 0x0000000000000000000000000000000000000008;", "0x08"),
        ("address payable constant PAIRING = payable(address(7));", "0x07"),
        ("address public immutable PAIRING = address(uint160(6));", "0x06"),
    ],
)
def test_solidity_call_through_an_address_constant(
    tmp_path: Path, declaration: str, expected: str
) -> None:
    source = _solidity("(ok, ) = PAIRING.staticcall(data);", members=declaration)
    assert _scan(tmp_path, source) == [(4, expected)]


def test_assembly_call_through_a_numeric_constant(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    uint256 private constant MODEXP = 0x05;\n"
        "    function f() external view returns (bool ok) {\n"
        "        assembly {\n"
        "            ok := staticcall(gas(), MODEXP, 0x00, 0xc0, 0x00, 0x20)\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == [(5, "0x05")]


def test_file_level_constant_is_resolved(tmp_path: Path) -> None:
    source = "address constant VERIFIER = address(0x100);\n" + _solidity(
        "(ok, ) = VERIFIER.staticcall(data);"
    )
    assert _scan(tmp_path, source) == [(5, "0x100")]


def test_assembly_call_spanning_lines_cites_the_keyword_line(tmp_path: Path) -> None:
    source = _assembly(
        "ok := staticcall(\n"
        "                gas(),\n"
        "                0x08, // pairing\n"
        "                0x00,\n"
        "                0xc0,\n"
        "                0x00,\n"
        "                0x20\n"
        "            )"
    )
    assert _scan(tmp_path, source) == [(4, "0x08")]


def test_solidity_call_spanning_lines_cites_the_keyword_line(tmp_path: Path) -> None:
    source = _solidity(
        "(ok, ) = address(0x08)\n            .staticcall(\n                data\n            );"
    )
    assert _scan(tmp_path, source) == [(5, "0x08")]


def test_padded_address_is_reported_in_canonical_form(tmp_path: Path) -> None:
    source = _solidity(
        "(ok, ) = address(0x0000000000000000000000000000000000000008).staticcall(data);"
    )
    assert _scan(tmp_path, source) == [(4, "0x08")]


def test_two_precompile_calls_on_one_line_are_both_reported(tmp_path: Path) -> None:
    source = _assembly(
        "ok := and(staticcall(gas(), 6, 0, 0, 0, 0), staticcall(gas(), 7, 0, 0, 0, 0))"
    )
    assert _scan(tmp_path, source) == [(4, "0x06"), (4, "0x07")]


def test_same_precompile_twice_on_one_line_is_reported_once(tmp_path: Path) -> None:
    source = _assembly(
        "ok := and(staticcall(gas(), 8, 0, 0, 0, 0), staticcall(gas(), 8, 0, 0, 0, 0))"
    )
    assert _scan(tmp_path, source) == [(4, "0x08")]


def test_memory_safe_assembly_annotation_is_supported(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    function f() external view returns (bool ok) {\n"
        '        assembly ("memory-safe") {\n'
        "            ok := staticcall(gas(), 1, 0x00, 0x80, 0x40, 0x20)\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == [(4, "0x01")]


# --- False positives the previous rule reported ------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # Literal on the line is not the call target.
        "uint256 x = 0x05; (ok, ) = target.call(data); x;",
        "(ok, ) = target.call{value: 0x01}(data);",
        "(ok, ) = target.staticcall(abi.encode(0x08, data));",
        # address(N) that is not the receiver of a low-level call.
        "address owner = address(1); (ok, ) = target.call(data); owner;",
        "ok = target == address(8);",
        # Non-precompile receivers.
        "(ok, ) = address(4).staticcall(data);",
        "(ok, ) = address(0x09).staticcall(data);",
        "(ok, ) = address(0).call(data);",
        "(ok, ) = address(0x1000).staticcall(data);",
        "(ok, ) = address(this).call(data);",
        "(ok, ) = address(uint160(uint256(keccak256(data)))).call(data);",
    ],
)
def test_solidity_lines_that_are_not_precompile_calls(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _solidity(body)) == []


@pytest.mark.parametrize(
    "call",
    [
        # Precompile-valued literals in non-target positions.
        "ok := call(gas(), target, 0, 0x10, 0x44, 0x00, 0x00)",
        "ok := call(gas(), target, 0, add(data, 0x20), 0x100, 0x00, 0x00)",
        "ok := staticcall(0x08, target, 0x00, 0x05, 0x06, 0x07)",
        "ok := delegatecall(gas(), target, 0x01, 0x05, 0x00, 0x00)",
        # Other precompiles and ordinary targets.
        "ok := staticcall(gas(), 4, 0x00, 0x20, 0x00, 0x20)",
        "ok := staticcall(gas(), 2, 0x00, 0x20, 0x00, 0x20)",
        "ok := call(gas(), caller(), 0, 0x00, 0x00, 0x00, 0x00)",
        "ok := staticcall(gas(), mload(0x08), 0x00, 0x20, 0x00, 0x20)",
        "ok := staticcall(gas(), add(1, 0), 0x00, 0x20, 0x00, 0x20)",
        # Not calls at all.
        "mstore(0x08, 1)",
        "ok := eq(1, 0x01)",
    ],
)
def test_assembly_lines_that_are_not_precompile_calls(tmp_path: Path, call: str) -> None:
    assert _scan(tmp_path, _assembly(call)) == []


def test_user_function_named_like_a_call_outside_assembly_is_ignored(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    function call(uint256 a, uint256 b) internal pure returns (uint256) {\n"
        "        return a + b;\n"
        "    }\n"
        "    function f() external pure returns (uint256) { return call(7, 8); }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_helper_functions_ending_in_call_are_ignored(tmp_path: Path) -> None:
    source = _solidity("functionCall(address(8), data); _call(address(1), data); ok = true;")
    assert _scan(tmp_path, source) == []


def test_constant_that_is_never_a_call_target_is_not_a_sink(tmp_path: Path) -> None:
    source = _solidity("ok = target == PAIRING;", members="address constant PAIRING = address(8);")
    assert _scan(tmp_path, source) == []


def test_non_precompile_constant_receiver_is_ignored(tmp_path: Path) -> None:
    source = _solidity(
        "(ok, ) = WETH.call(data);",
        members="address constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;",
    )
    assert _scan(tmp_path, source) == []


def test_mutable_state_variable_receiver_is_ignored(tmp_path: Path) -> None:
    source = _solidity(
        "(ok, ) = verifier.staticcall(data);", members="address verifier = address(8);"
    )
    assert _scan(tmp_path, source) == []


def test_conflicting_constant_definitions_are_not_resolved(tmp_path: Path) -> None:
    source = (
        "contract A { address constant V = address(8); }\n"
        "contract B {\n"
        "    address constant V = address(0xdead);\n"
        "    function f(bytes memory data) external view returns (bool ok) {\n"
        "        (ok, ) = V.staticcall(data);\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_member_receiver_is_not_resolved_as_a_constant(tmp_path: Path) -> None:
    source = _solidity(
        "(ok, ) = config.PAIRING.staticcall(data);",
        members="address constant PAIRING = address(8);",
    )
    assert _scan(tmp_path, source) == []


def test_precompile_calls_in_comments_and_strings_are_ignored(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    // (ok, ) = address(8).staticcall(data);\n"
        "    /* assembly { ok := staticcall(gas(), 1, 0, 0, 0, 0) } */\n"
        "    function f() external pure returns (string memory) {\n"
        '        return "address(8).staticcall(data) staticcall(gas(), 1, 0, 0, 0, 0)";\n'
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_unbalanced_call_does_not_raise(tmp_path: Path) -> None:
    source = "contract A { function f() external { assembly { let ok := staticcall(gas(), 1, 0\n"
    assert _scan(tmp_path, source) == []


def test_unterminated_assembly_block_does_not_raise(tmp_path: Path) -> None:
    source = (
        "contract A { function f() external { assembly {\n ok := staticcall(gas(), 8, 0, 0, 0, 0)\n"
    )
    assert _scan(tmp_path, source) == [(2, "0x08")]


# --- Unit contracts ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("1", 1),
        ("0x01", 1),
        ("0X08", 8),
        ("0x0000000000000000000000000000000000000008", 8),
        ("address(8)", 8),
        ("address(0x100)", 256),
        ("address(uint160(8))", 8),
        ("payable(address(uint160(0x05)))", 5),
        ("( address ( 7 ) )", 7),
        ("uint256(6)", 6),
    ],
)
def test_parse_address_value_accepts_literal_forms(expression: str, expected: int) -> None:
    assert parse_address_value(expression) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "",
        "   ",
        "target",
        "address(this)",
        "address(target)",
        "add(1, 0)",
        "1 + 0",
        "0x",
        "0xzz",
        "-1",
        "1e3",
        "address(8",
        "address()",
        "keccak256(1)",
    ],
)
def test_parse_address_value_rejects_everything_else(expression: str) -> None:
    assert parse_address_value(expression) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1, "0x01"),
        (5, "0x05"),
        (8, "0x08"),
        (11, "0x0b"),
        (16, "0x10"),
        (17, "0x11"),
        (256, "0x100"),
    ],
)
def test_canonical_address(value: int, expected: str) -> None:
    assert canonical_address(value) == expected


def test_tracked_precompiles_are_the_quantum_relevant_set() -> None:
    assert TRACKED_PRECOMPILES == frozenset(
        {0x01, 0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x100}
    )
    for untracked in (0x00, 0x02, 0x03, 0x04, 0x09, 0x0A, 0x12):
        assert untracked not in TRACKED_PRECOMPILES


def test_find_precompile_calls_returns_zero_based_lines_in_source_order() -> None:
    source = prepare_source_for_scan(
        _solidity(
            "(ok, ) = address(6).staticcall(data);\n        (ok, ) = address(1).staticcall(data);"
        )
    )
    assert find_precompile_calls(source) == [(3, "0x06"), (4, "0x01")]


def test_find_precompile_calls_on_empty_source() -> None:
    assert find_precompile_calls("") == []
