"""Tests for the table of functions the signer answer is built on."""

from __future__ import annotations

import ast
import sys
import time
from pathlib import Path

import pytest

from scanner.functions import (
    CONSTRUCTOR,
    CONTRACT,
    FALLBACK,
    FILE_LEVEL,
    FUNCTION,
    INTERFACE,
    LIBRARY,
    MODIFIER,
    RECEIVE,
    FunctionScope,
    find_functions,
    function_index_at_line,
)
from scanner.lexer import prepare_source_for_scan
from scanner.limits import MAX_FUNCTION_HEADER_CHARS

REPO_ROOT = Path(__file__).resolve().parents[1]
TIME_BUDGET_SECONDS = 5.0


def _table(source: str) -> list[tuple[str, str, str, str]]:
    return [
        (scope.kind, scope.name, scope.container, scope.visibility)
        for scope in find_functions(prepare_source_for_scan(source))
    ]


def _body(source: str, scope: FunctionScope) -> str:
    return source[scope.body_start : scope.body_end + 1]


# --- What is found ---------------------------------------------------------------------------


def test_function_of_a_contract_is_found_with_its_name_and_visibility() -> None:
    source = "contract C {\n    function permit(address owner) external { x = 1; }\n}\n"
    (scope,) = find_functions(source)
    assert (scope.kind, scope.name, scope.container, scope.visibility) == (
        FUNCTION,
        "permit",
        CONTRACT,
        "external",
    )
    assert source[scope.start :].startswith("function permit")
    assert _body(source, scope) == "{ x = 1; }"
    assert source[scope.header_start : scope.body_start] == " external "


@pytest.mark.parametrize("visibility", ["external", "public", "internal", "private"])
def test_each_visibility_is_read(visibility: str) -> None:
    assert _table(f"contract C {{ function f() {visibility} view {{}} }}") == [
        (FUNCTION, "f", CONTRACT, visibility)
    ]


def test_function_without_a_visibility_keyword_has_none() -> None:
    assert _table("contract C { function f() { } }") == [(FUNCTION, "f", CONTRACT, "")]


@pytest.mark.parametrize(
    ("head", "kind"),
    [
        ("constructor(address a) ", CONSTRUCTOR),
        ("constructor() public ", CONSTRUCTOR),
        ("fallback() external payable ", FALLBACK),
        ("fallback(bytes calldata data) external returns (bytes memory) ", FALLBACK),
        ("receive() external payable ", RECEIVE),
    ],
)
def test_special_functions_are_found_without_a_name(head: str, kind: str) -> None:
    (row,) = _table(f"contract C {{ {head}{{ x = 1; }} }}")
    assert row[:3] == (kind, "", CONTRACT)


def test_unnamed_function_of_old_solidity_is_a_function_without_a_name() -> None:
    assert _table("contract C { function() external payable { } }") == [
        (FUNCTION, "", CONTRACT, "external")
    ]


@pytest.mark.parametrize(
    "head",
    ["modifier onlyOwner ", "modifier onlyOwner() ", "modifier signed(bytes32 h, bytes memory s) "],
)
def test_modifier_is_found_with_and_without_a_parameter_list(head: str) -> None:
    (row,) = _table(f"contract C {{ {head}{{ require(ok); _; }} }}")
    assert row == (MODIFIER, head.split()[1].split("(")[0], CONTRACT, "")


def test_modifier_has_no_visibility_even_when_its_header_holds_the_word() -> None:
    assert _table("contract C { modifier m() virtual public { _; } }") == [
        (MODIFIER, "m", CONTRACT, "")
    ]


@pytest.mark.parametrize(
    ("container", "expected"),
    [
        ("contract C", CONTRACT),
        ("abstract contract C", CONTRACT),
        ("contract C is A, B(1), D", CONTRACT),
        ("library L", LIBRARY),
        ("interface I", INTERFACE),
    ],
)
def test_container_of_a_function_is_read(container: str, expected: str) -> None:
    assert _table(f"{container} {{ function f() internal {{ }} }}") == [
        (FUNCTION, "f", expected, "internal")
    ]


def test_function_outside_every_container_is_at_file_level() -> None:
    source = "function free() pure returns (uint256) { return 1; }\ncontract C { }\n"
    assert _table(source) == [(FUNCTION, "free", FILE_LEVEL, "")]


def test_function_after_a_container_is_not_put_inside_it() -> None:
    source = "library L { function a() internal {} }\nfunction b() pure {}\n"
    assert _table(source) == [(FUNCTION, "a", LIBRARY, "internal"), (FUNCTION, "b", FILE_LEVEL, "")]


def test_functions_are_listed_in_source_order_and_do_not_overlap() -> None:
    source = (
        "contract A { function one() public {} function two() internal {} }\n"
        "library B { function three() internal {} }\n"
    )
    found = find_functions(source)
    assert [scope.name for scope in found] == ["one", "two", "three"]
    for before, after in zip(found, found[1:], strict=False):
        assert before.body_end < after.start


def test_header_with_modifiers_overrides_and_returns_is_walked_to_the_body() -> None:
    source = (
        "contract C {\n"
        "    function f(uint256 a)\n"
        "        public\n"
        "        virtual\n"
        "        override(A, B)\n"
        "        onlyRole(keccak256(abi.encode(a, [1, 2])))\n"
        "        returns (uint256[] memory out, bytes32)\n"
        "    {\n"
        "        return (out, 0);\n"
        "    }\n"
        "}\n"
    )
    (scope,) = find_functions(source)
    assert (scope.name, scope.visibility) == ("f", "public")
    assert _body(source, scope).startswith("{\n        return")


def test_braces_inside_the_body_do_not_end_it() -> None:
    source = "contract C { function f() public { if (a) { b = S({x: 1}); } else { c(); } } }"
    (scope,) = find_functions(source)
    assert _body(source, scope) == "{ if (a) { b = S({x: 1}); } else { c(); } }"


# --- What is left out -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "declaration",
    [
        "function f(uint256 a) external returns (uint256);",
        "function f() external;",
        "function f() public virtual;",
    ],
)
def test_declaration_without_a_body_is_not_listed(declaration: str) -> None:
    source = f"interface I {{ {declaration} function g() external {{ }} }}"
    assert [row[1] for row in _table(source)] == ["g"]


def test_function_type_in_a_declaration_is_not_a_function() -> None:
    source = (
        "contract C {\n"
        "    function (bytes32) internal view returns (address) recoverer;\n"
        "    function real(function (uint256) external callback) public { callback(1); }\n"
        "}\n"
    )
    assert _table(source) == [(FUNCTION, "real", CONTRACT, "public")]


def test_yul_function_is_part_of_the_solidity_function_around_it() -> None:
    source = (
        "library L {\n"
        "    function outer(bytes32 h) internal view returns (bool ok) {\n"
        "        assembly {\n"
        "            function inner(a, b) -> c { c := add(a, b) }\n"
        "            ok := inner(h, 1)\n"
        "        }\n"
        "    }\n"
        "    function after() internal {}\n"
        "}\n"
    )
    assert [row[1] for row in _table(source)] == ["outer", "after"]


@pytest.mark.parametrize(
    "source",
    [
        "contract C { uint256 functionCount; function real() public {} }",
        "contract C { uint256 myfunction; function real() public {} }",
        "contract C { uint256 Function; function real() public {} }",
        "contract C { address constructorArgs; function real() public {} }",
        "contract C { function real() public { receiveFunds(); fallbackTo(1); } }",
        "contract C { uint256 $function; function real() public {} }",
        "contract Library { function real() public {} }",
        "contract C { address modifierOf; function real() public {} }",
    ],
)
def test_word_that_only_resembles_a_keyword_is_not_a_head(source: str) -> None:
    assert [row[1] for row in _table(source)] == ["real"]


def test_container_named_like_a_keyword_keeps_its_own_kind() -> None:
    assert _table("contract Library { function f() public {} }") == [
        (FUNCTION, "f", CONTRACT, "public")
    ]
    assert _table("library Contract { function f() public {} }") == [
        (FUNCTION, "f", LIBRARY, "public")
    ]


def test_comment_and_string_that_look_like_a_function_are_ignored() -> None:
    source = (
        "contract C {\n"
        "    // function ghost() public { }\n"
        "    /* function ghost2() public { } */\n"
        '    string constant TEXT = "function ghost3() public { }";\n'
        "    function real() public { }\n"
        "}\n"
    )
    assert [row[1] for row in _table(source)] == ["real"]


@pytest.mark.parametrize(
    "source",
    [
        "contract C { function f( public { } }",
        "contract C { function f() public { ",
        "contract C { function f() public returns (uint256 { } }",
        "contract C { function f() public ) { } }",
        "contract C { function f() public ] { } }",
        "contract C { function f() public } function g() public { } }",
        "function",
        "function f",
        "modifier",
        "constructor",
        "",
        "}}}}))))]]]]",
        "((((",
    ],
)
def test_malformed_head_is_left_out_and_never_raises(source: str) -> None:
    names = [row[1] for row in _table(source)]
    assert "f" not in names


def test_function_after_a_declaration_cut_short_is_still_found() -> None:
    source = "contract C { function f() public returns (uint256) function g() public { } }"
    assert [row[1] for row in _table(source)] == ["g"]


def test_unclosed_bracket_in_a_header_takes_the_functions_after_it() -> None:
    """Any closer closes the innermost open bracket, so the list runs to the last brace."""
    source = "contract C { function f() public returns (uint256; function g() public { } }"
    assert _table(source) == []


def test_header_up_to_the_limit_is_walked() -> None:
    filler = "m " * ((MAX_FUNCTION_HEADER_CHARS - 16) // 2)
    assert [row[1] for row in _table(f"contract C {{ function f() public {filler}{{ }} }}")] == [
        "f"
    ]


def test_header_past_the_limit_is_left_out_and_the_next_function_is_found() -> None:
    filler = "m " * (MAX_FUNCTION_HEADER_CHARS // 2 + 8)
    source = (
        f"contract C {{ function f() public {filler}{{ }} }}\n"
        "contract D { function g() public { } }"
    )
    assert [row[1] for row in _table(source)] == ["g"]


# --- Entry points ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("contract C { function f() external {} }", True),
        ("contract C { function f() public {} }", True),
        ("abstract contract C { function f() public virtual {} }", True),
        ("contract C { function f() {} }", True),
        ("contract C { function() external payable {} }", True),
        ("contract C { fallback() external {} }", True),
        ("contract C { receive() external payable {} }", True),
        ("contract C { constructor() {} }", True),
        ("contract C { function f() internal {} }", False),
        ("contract C { function f() private {} }", False),
        ("contract C { modifier m() { _; } }", False),
        ("library L { function f() external {} }", False),
        ("library L { function f() public {} }", False),
        ("library L { function f() internal {} }", False),
        ("interface I { function f() external {} }", False),
        ("function f() pure {}", False),
    ],
)
def test_only_what_a_contract_exposes_is_an_entry(source: str, expected: bool) -> None:
    (scope,) = find_functions(source)
    assert scope.is_entry is expected


# --- Which function a line belongs to ------------------------------------------------------------


def _owner(source: str, needle: str) -> str | None:
    functions = find_functions(source)
    starts = [scope.start for scope in functions]
    offset = source.index(needle)
    line_start = source.rfind("\n", 0, offset) + 1
    line_end = source.find("\n", offset)
    line_end = len(source) if line_end == -1 else line_end
    index = function_index_at_line(functions, starts, line_start, line_end)
    return None if index is None else functions[index].name


LINES = (
    "contract C {\n"
    "    address stored = makeOne();\n"
    "    function first() public {\n"
    "        inFirst();\n"
    "    }\n"
    "\n"
    "    function second() public { inSecond(); }\n"
    "    function third() public { a(); } function fourth() public { b(); }\n"
    "}\n"
)


def test_line_inside_a_body_belongs_to_that_function() -> None:
    assert _owner(LINES, "inFirst") == "first"
    assert _owner(LINES, "inSecond") == "second"


def test_first_and_last_line_of_a_function_belong_to_it() -> None:
    assert _owner(LINES, "function first") == "first"
    assert _owner(LINES, "    }\n\n") == "first"


def test_line_outside_every_function_belongs_to_none() -> None:
    assert _owner(LINES, "makeOne") is None
    assert _owner(LINES, "contract C") is None
    assert _owner("contract C {}\n\n", "contract") is None


def test_line_shared_by_two_functions_belongs_to_none() -> None:
    assert _owner(LINES, "a();") is None
    assert _owner(LINES, "b();") is None


def test_empty_line_between_functions_belongs_to_none() -> None:
    functions = find_functions(LINES)
    starts = [scope.start for scope in functions]
    blank = LINES.index("\n\n") + 1
    assert function_index_at_line(functions, starts, blank, blank) is None


def test_no_functions_means_no_owner() -> None:
    assert function_index_at_line([], [], 0, 10) is None


# --- Cost and boundaries -----------------------------------------------------------------------


SIZE = 600_000
SLOW_SOURCES = {
    "heads-without-parameters": "function f " * (SIZE // 11),
    "heads-with-unclosed-parameters": "function f(" * (SIZE // 11),
    "heads-without-bodies": "function f() " * (SIZE // 13),
    "heads-with-long-headers": ("function f() " + "x " * 3000) * (SIZE // 6013),
    "heads-then-bracket-pairs": "function f() " * 2000 + "() " * (SIZE // 3),
    "unclosed-bodies": "function f() { " * (SIZE // 15),
    "unclosed-brackets": "(" * SIZE,
    "closers-only": "}" * SIZE,
    "modifier-heads": "modifier m " * (SIZE // 11),
    "container-heads": "contract C " * (SIZE // 11),
    "container-heads-with-parents": "contract C is A(b) " * (SIZE // 19),
    "long-name": "function " + "a" * SIZE + "() public { }",
}


@pytest.mark.parametrize("name", sorted(SLOW_SOURCES))
def test_source_written_to_be_slow_is_read_within_the_time_budget(name: str) -> None:
    source = SLOW_SOURCES[name]
    started = time.perf_counter()
    found = find_functions(source)
    elapsed = time.perf_counter() - started
    assert elapsed < TIME_BUDGET_SECONDS, f"{name} took {elapsed:.2f}s"
    assert len(found) <= 1


def test_functions_module_uses_the_standard_library_and_scanner_only() -> None:
    tree = ast.parse((REPO_ROOT / "src" / "scanner" / "functions.py").read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    assert roots - {"scanner", "__future__"} <= set(sys.stdlib_module_names)
    assert roots <= {"__future__", "re", "bisect", "dataclasses", "scanner"}
