"""The scanner on text written to be slow, deep or huge.

Each timed shape is at least 200,000 characters. Before the scan was made to run
in time proportional to its input, the worst of these took over a minute at this
size; they now take a fraction of a second. The budget is generous so that a slow
machine does not fail it, and still far below what a quadratic scan needs.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import pytest

from scanner import limits, sink_scanner
from scanner.assembly import assembly_blocks, yul_calls
from scanner.assembly_selector_calls import find_assembly_selector_calls, selector_word
from scanner.indirect_calls import find_indirect_signature_calls
from scanner.limits import (
    MAX_CALL_SPAN,
    MAX_EXPRESSION_CHARS,
    ScanLimitError,
)
from scanner.precompile_calls import find_precompile_calls, parse_address_value
from scanner.signature_functions import ERC1271_PATTERN
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source

HOSTILE_CHARS = 200_000
TIME_BUDGET_SECONDS = 5.0

_ASSEMBLY_OPEN = "contract A { function f() public { assembly {\n"
_ERC1271_CALL = "pop(staticcall(gas(), s, add(m, 0x1c), 4, 0, 0))\n"
_ENCODED_CALL = "abi.encodeCall(I.isValidSignature, (h, s));\n"


def _numbered(template: str, size: int) -> str:
    """Repeat ``template`` with a running number until about ``size`` characters."""
    count = size // (len(template) + 2)
    return "".join(template.format(i=index) for index in range(count))


# name -> builder taking the target size in characters.
HOSTILE_SHAPES: dict[str, Callable[[int], str]] = {
    # Brackets that never close: each one used to be scanned to the end of the file.
    "unclosed-assembly-blocks": lambda n: "assembly { " * (n // 11),
    "unclosed-permit-calls": lambda n: "token.permit(" * (n // 13),
    "unclosed-encode-with-selector": lambda n: "abi.encodeWithSelector(" * (n // 23),
    "unclosed-encode-call": lambda n: "abi.encodeCall(I.permit, (" * (n // 26),
    "unclosed-staticcalls": lambda n: "x.staticcall(" * (n // 13),
    "unclosed-library-calls": lambda n: "ECDSA.recover(" * (n // 14),
    "unclosed-address-casts": lambda n: "address(" * (n // 8),
    "unclosed-function-heads": lambda n: "function permit(" * (n // 16),
    "open-parentheses": lambda n: "(" * n,
    "open-braces": lambda n: "{" * n,
    "unclosed-contracts": lambda n: "contract X { " * (n // 13),
    "unclosed-yul-calls": lambda n: "assembly { " + "staticcall(gas(), 5, " * (n // 21),
    "unclosed-mstores": lambda n: "assembly { " + "mstore(m, " * (n // 10),
    # Brackets that do close, nested deeply.
    "nested-parentheses": lambda n: "(" * (n // 2) + ")" * (n // 2),
    "nested-braces": lambda n: "{" * (n // 2) + "}" * (n // 2),
    "nested-assembly-blocks": lambda n: "assembly { " * (n // 12) + "}" * (n // 12),
    "nested-permit-calls": lambda n: "token.permit(a, " * (n // 17) + "b" + ")" * (n // 17),
    "nested-encode-with-selector": lambda n: (
        "abi.encodeWithSelector(I.permit.selector, " * (n // 43) + "b" + ")" * (n // 43)
    ),
    "nested-encode-call": lambda n: (
        "abi.encodeCall(I.permit, (" * (n // 28) + "b" + "))" * (n // 28)
    ),
    "nested-receiver-casts": lambda n: (
        "address(" * (n // 9) + "x" + ")" * (n // 9) + ".staticcall(y);"
    ),
    "nested-pointer-additions": lambda n: (
        "assembly { mstore(" + "add(" * (n // 8) + "m" + ", 4)" * (n // 8) + ", 0x1626ba7e) "
        "pop(staticcall(gas(), s, m, 4, 0, 0)) }"
    ),
    "nested-shifts": lambda n: (
        "assembly { mstore(m, " + "shl(8, " * (n // 8) + "0x1626ba7e" + ")" * (n // 8) + ") }"
    ),
    "nested-mstores-below-the-span-limit": lambda n: (
        "assembly { " + ("mstore(m, " * 1_900 + "0" + ")" * 1_900 + "\n") * (n // 20_000) + " }"
    ),
    "nested-yul-calls-below-the-span-limit": lambda n: (
        "assembly { " + ("call(g, a, " * 1_700 + "0" + ")" * 1_700 + "\n") * (n // 20_000) + " }"
    ),
    # Statements whose terminator never comes: each head used to rescan the rest.
    "imports-without-semicolon": lambda n: "import " * (n // 7),
    "import-braces-without-semicolon": lambda n: "import { A " * (n // 11),
    "import-then-a-long-tail": lambda n: "import " + "x " * (n // 2),
    "address-constants-without-semicolon": lambda n: "address constant P = " * (n // 21),
    "selector-constants-without-semicolon": lambda n: "bytes4 constant S = " * (n // 20),
    "constant-with-a-long-value": lambda n: "uint256 constant X = " + "1 + " * (n // 4),
    "contract-heads-without-brace": lambda n: "contract X " * (n // 11),
    "using-without-semicolon": lambda n: "using " * (n // 6),
    # Many of something that is looked up against many of something else.
    "many-stores-and-calls": lambda n: (
        _ASSEMBLY_OPEN + ("mstore(m, 0x1626ba7e)\n" + _ERC1271_CALL) * (n // 72) + "}}}"
    ),
    "many-stores-then-many-calls": lambda n: (
        _ASSEMBLY_OPEN
        + _numbered("mstore(add(m, {i}), 0x1626ba7e)\n", n // 2)
        + _ERC1271_CALL * (n // 100)
        + "}}}"
    ),
    "one-name-declared-many-times": lambda n: (
        "bytes4 constant S = 0x1626ba7e;\n" * (n // 64)
        + _ASSEMBLY_OPEN
        + ("mstore(m, S)\n" + _ERC1271_CALL) * (n // 128)
        + "}}}"
    ),
    "many-names-many-calls": lambda n: (
        _numbered("address constant P{i} = address(0x05);\n", n // 2)
        + "contract A { function f() public {\n"
        + _numbered("P{i}.staticcall(x);\n", n // 2)
        + "}}"
    ),
    "many-let-bindings": lambda n: (
        "assembly { "
        + _numbered("let a{i} := 0x1626ba7e\n", n)
        + ("mstore(m, a5) " + _ERC1271_CALL) * 1_000
        + "}"
    ),
    "many-using-directives": lambda n: (
        "using ECDSA for bytes32;\n" * (n // 25) + "hash.recover(sig);\n" * 1_000
    ),
    # One very large thing.
    "one-call-with-many-arguments": lambda n: "token.permit(" + "a, " * (n // 3) + "b);",
    "one-call-holding-many-calls": lambda n: (
        "f(" + "token.permit(a,b,c,d,e,f,g), " * (n // 29) + "x)"
    ),
    "one-long-identifier": lambda n: "a" * n,
    "one-long-hex-literal": lambda n: "0x" + "f" * n,
    "one-long-member-chain": lambda n: "a." * (n // 2) + "permit(a,b,c)",
    "one-long-run-of-spaces-before-a-bracket": lambda n: "permit" + " " * n + "(",
    "closing-brackets-then-member-calls": lambda n: ").permit(" * (n // 9),
    # Text the lexer has to get through.
    "unclosed-block-comment": lambda n: "/*" + "x" * n,
    "unclosed-string": lambda n: '"' + "x" * n,
    "many-unclosed-strings": lambda n: '"\n' * (n // 2),
    "mixed-quotes": lambda n: "'\"" * (n // 2),
    "slashes": lambda n: "/" * n,
    "stars": lambda n: "*" * n,
    "nul-characters": lambda n: "\x00" * n,
    "non-ascii-characters": lambda n: "é" * n,
    "carriage-returns-only": lambda n: "contract A {}\r" * (n // 14),
    "one-character-lines": lambda n: "a\n" * (n // 2),
    # Ordinary sinks, many times over.
    "many-ecrecover-lines": lambda n: "ecrecover(h, v, r, s);\n" * (n // 23),
    "many-permit-lines": lambda n: "token.permit(a, b, c, d, e, f, g);\n" * (n // 35),
    "many-precompile-lines": lambda n: "address(0x05).staticcall(x);\n" * (n // 29),
    "many-signature-strings": lambda n: (
        'abi.encodeWithSignature("isValidSignature(bytes32,bytes)", h, s);\n' * (n // 66)
    ),
    "many-sent-encoded-calls": lambda n: (
        "x.staticcall(abi.encodeCall(I.isValidSignature, (h, s)));\n" * (n // 57)
    ),
    # One encoded call, so that every low-level call in the file is looked at.
    "unclosed-call-options": lambda n: _ENCODED_CALL + "x.call{" * (n // 7),
    "nested-call-options": lambda n: _ENCODED_CALL + "x.call{" * (n // 8) + "}" * (n // 8),
    "call-options-nested-around-sent-calls": lambda n: (
        "x.call{value: " * (n // 60) + "0" + ("}(" + _ENCODED_CALL.rstrip(";\n") + ")") * (n // 60)
    ),
    "spaces-after-call-keywords": lambda n: _ENCODED_CALL + ("x.call" + " " * 94) * (n // 100),
    "spaces-after-call-options": lambda n: _ENCODED_CALL + ("x.call{}" + " " * 92) * (n // 100),
    "spaces-inside-low-level-calls": lambda n: _ENCODED_CALL + ("x.call(" + " " * 93) * (n // 100),
}


def _write(tmp_path: Path, source: str, name: str = "Case.sol") -> Path:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8", newline="")
    return path


@pytest.mark.parametrize("shape", sorted(HOSTILE_SHAPES))
def test_hostile_shape_is_scanned_within_the_time_budget(shape: str, tmp_path: Path) -> None:
    source = HOSTILE_SHAPES[shape](HOSTILE_CHARS)
    assert len(source) >= HOSTILE_CHARS * 0.9
    path = _write(tmp_path, source)

    started = time.perf_counter()
    findings = scan_solidity_file(str(path))
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_BUDGET_SECONDS, f"{shape}: {elapsed:.2f}s for {len(source)} characters"
    assert all(1 <= int(finding["line_number"]) for finding in findings)


@pytest.mark.parametrize(
    ("shape", "expected"),
    [
        # Real sinks are still found in bulk, one per line.
        ("many-ecrecover-lines", HOSTILE_CHARS // 23),
        ("many-permit-lines", HOSTILE_CHARS // 35),
        ("many-precompile-lines", HOSTILE_CHARS // 29),
        ("many-signature-strings", HOSTILE_CHARS // 66),
        ("many-sent-encoded-calls", HOSTILE_CHARS // 57),
        ("unclosed-call-options", 1),
        ("nested-call-options", 1),
        ("call-options-nested-around-sent-calls", 1),
        ("spaces-after-call-keywords", 1),
        ("many-stores-and-calls", HOSTILE_CHARS // 72),
        # Shapes that only look like sinks report nothing.
        ("unclosed-permit-calls", 0),
        ("unclosed-assembly-blocks", 0),
        ("nested-pointer-additions", 0),
        ("one-call-with-many-arguments", 0),
        ("imports-without-semicolon", 0),
    ],
)
def test_hostile_shape_finding_count(shape: str, expected: int, tmp_path: Path) -> None:
    path = _write(tmp_path, HOSTILE_SHAPES[shape](HOSTILE_CHARS))
    assert len(scan_solidity_file(str(path))) == expected


def test_scan_time_grows_in_proportion_to_the_input(tmp_path: Path) -> None:
    """Five times the input must not cost anything like twenty-five times the time."""

    def seconds(size: int) -> float:
        path = _write(tmp_path, HOSTILE_SHAPES["unclosed-assembly-blocks"](size), f"S{size}.sol")
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            scan_solidity_file(str(path))
            best = min(best, time.perf_counter() - started)
        return best

    small = seconds(HOSTILE_CHARS)
    large = seconds(HOSTILE_CHARS * 5)
    assert large < max(small, 0.01) * 15


@pytest.mark.parametrize(
    "shape",
    [
        "unclosed-call-options",
        "call-options-nested-around-sent-calls",
        "spaces-inside-low-level-calls",
    ],
)
def test_time_to_find_low_level_calls_grows_in_proportion_to_the_input(shape: str) -> None:
    """Each timed scan is of a text not scanned before, so nothing kept from another helps."""

    def seconds(size: int) -> float:
        best = float("inf")
        for attempt in range(3):
            source = HOSTILE_SHAPES[shape](size) + f"\nuint256 constant A{attempt} = {size};\n"
            started = time.perf_counter()
            scan_solidity_source(source)
            best = min(best, time.perf_counter() - started)
        return best

    small = seconds(HOSTILE_CHARS)
    large = seconds(HOSTILE_CHARS * 5)
    assert large < max(small, 0.01) * 15


@pytest.mark.parametrize(
    "build",
    [
        lambda size: "token.permit(" * (size // 13),
        lambda size: "token.permit(a, " * (size // 18) + "b" + ")" * (size // 18),
    ],
    ids=["unclosed-permit-calls", "nested-permit-calls"],
)
def test_second_scan_of_an_equal_text_costs_no_more_than_the_first(
    build: Callable[[int], str],
) -> None:
    """Regression: an equal text in a new string object took eight times as long to scan."""

    def seconds() -> float:
        source = build(limits.MAX_SOURCE_CHARS - 1)  # a new string object each time
        assert len(source) <= limits.MAX_SOURCE_CHARS
        started = time.perf_counter()
        scan_solidity_source(source)
        return time.perf_counter() - started

    first = seconds()
    repeat = min(seconds(), seconds())
    assert repeat < max(first, 0.05) * 3, f"first {first:.2f}s, repeat {repeat:.2f}s"


# --- Assembly blocks ------------------------------------------------------------------


def test_assembly_inside_an_assembly_block_is_part_of_that_block() -> None:
    source = "assembly { assembly { } }"
    assert assembly_blocks(source) == [(9, len(source) - 1)]


def test_assembly_blocks_side_by_side_are_separate() -> None:
    source = "assembly { } assembly { }"
    assert assembly_blocks(source) == [(9, 11), (22, 24)]


def test_unclosed_assembly_block_runs_to_the_end_and_hides_later_ones() -> None:
    source = "assembly { assembly { assembly {"
    assert assembly_blocks(source) == [(9, len(source))]


def test_call_inside_nested_assembly_is_reported_once(tmp_path: Path) -> None:
    source = (
        "contract A { function f() public { assembly { assembly {\n"
        "mstore(m, 0x1626ba7e)\n" + _ERC1271_CALL + "} } } }\n"
    )
    findings = scan_solidity_file(str(_write(tmp_path, source)))
    assert [(f["line_number"], f["matched_pattern"]) for f in findings] == [(3, ERC1271_PATTERN)]


# --- The call span limit ----------------------------------------------------------------


def _yul_call_spanning(span: int) -> str:
    """An assembly block with one precompile call whose brackets are ``span`` apart."""
    head = "staticcall("
    arguments = "gas(), 5, 0, 0, 0, 0"
    padding = " " * (span - 1 - len(arguments))
    return "assembly { pop(" + head + arguments + padding + ")) }"


@pytest.mark.parametrize(("extra", "found"), [(-1, True), (0, True), (1, False), (1_000, False)])
def test_yul_call_is_read_up_to_the_span_limit(extra: int, found: bool) -> None:
    source = _yul_call_spanning(MAX_CALL_SPAN + extra)
    open_index = source.index("staticcall(") + len("staticcall")
    assert source.index("))", open_index) - open_index == MAX_CALL_SPAN + extra
    (block,) = assembly_blocks(source)
    assert bool(list(yul_calls(source, *block))) is found
    assert bool(find_precompile_calls(source)) is found


# --- The expression limit ----------------------------------------------------------------

_AT_AND_PAST = [(-1, True), (0, True), (1, False), (1_000, False)]


def _padded(prefix: str, suffix: str, length: int) -> str:
    """``prefix`` and ``suffix`` with spaces between them, ``length`` characters in all."""
    return prefix + " " * (length - len(prefix) - len(suffix)) + suffix


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_selector_expression_limit(extra: int, resolved: bool) -> None:
    expression = _padded("shl(224,", "0x1626ba7e)", MAX_EXPRESSION_CHARS + extra)
    assert len(expression) == MAX_EXPRESSION_CHARS + extra
    assert (selector_word(expression) is not None) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_address_expression_limit(extra: int, resolved: bool) -> None:
    expression = _padded("address(", "0x05)", MAX_EXPRESSION_CHARS + extra)
    assert (parse_address_value(expression) == 5) is resolved


def test_address_expression_limit_ignores_surrounding_space() -> None:
    expression = _padded("address(", "0x05)", MAX_EXPRESSION_CHARS)
    assert parse_address_value("   " + expression + "   ") == 5


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_address_constant_value_limit(extra: int, resolved: bool) -> None:
    value = _padded("address(", "0x05)", MAX_EXPRESSION_CHARS + extra)
    source = (
        f"address constant P = {value};\n"
        "contract A { function f() public { P.staticcall(x); } }\n"
    )
    assert bool(find_precompile_calls(source)) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_pointer_expression_limit(extra: int, resolved: bool) -> None:
    pointer = _padded("add(m,", "0x1c)", MAX_EXPRESSION_CHARS + extra)
    source = f"assembly {{ mstore(m, 0x1626ba7e) pop(staticcall(gas(),s,{pointer},4,0,0)) }}"
    assert bool(find_assembly_selector_calls(source)) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_store_pointer_expression_limit(extra: int, resolved: bool) -> None:
    pointer = _padded("add(m,", "0x1c)", MAX_EXPRESSION_CHARS + extra)
    source = (
        f"assembly {{ mstore({pointer},shl(224, 0x1626ba7e)) "
        "pop(staticcall(gas(), s, add(m, 0x1c), 4, 0, 0)) }"
    )
    assert bool(find_assembly_selector_calls(source)) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_stored_value_expression_limit(extra: int, resolved: bool) -> None:
    value = _padded("shl(224,", "0x1626ba7e)", MAX_EXPRESSION_CHARS + extra)
    source = f"assembly {{ mstore(m,{value}) pop(staticcall(gas(), s, m, 4, 0, 0)) }}"
    assert bool(find_assembly_selector_calls(source)) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_let_binding_expression_limit(extra: int, resolved: bool) -> None:
    value = _padded("shl(224,", "0x1626ba7e)", MAX_EXPRESSION_CHARS + extra)
    source = (
        f"assembly {{ let word := {value}\nmstore(m, word) pop(staticcall(gas(), s, m, 4, 0, 0)) }}"
    )
    assert bool(find_assembly_selector_calls(source)) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_selector_declaration_value_limit(extra: int, resolved: bool) -> None:
    # The declared value is everything between ``=`` and ``;``.
    value = _padded("", "0x1626ba7e", MAX_EXPRESSION_CHARS + extra)
    source = (
        f"uint256 constant WORD ={value};\n"
        "contract A { function f() public { assembly {\n"
        "mstore(m, WORD) pop(staticcall(gas(), s, add(m, 0x1c), 4, 0, 0)) } } }"
    )
    assert bool(find_assembly_selector_calls(source)) is resolved


@pytest.mark.parametrize(("extra", "resolved"), _AT_AND_PAST)
def test_literal_selector_argument_limit(extra: int, resolved: bool) -> None:
    first = _padded("", "0x1626ba7e", MAX_EXPRESSION_CHARS + extra)
    source = f"abi.encodeWithSelector({first}, hash, signature);"
    assert bool(find_indirect_signature_calls(source)) is resolved


def test_unresolved_long_name_binding_still_hides_an_imported_one() -> None:
    """A local declaration too long to read is still a declaration of that name."""
    value = _padded("", "0x1626ba7e", MAX_EXPRESSION_CHARS + 1)
    local = (
        f"uint256 constant WORD ={value};\n"
        "contract A { function f() public { assembly {\n"
        "mstore(m, WORD) pop(staticcall(gas(), s, add(m, 0x1c), 4, 0, 0)) } } }"
    )
    imported = "uint256 constant WORD = 0x1626ba7e;\n"
    assert find_assembly_selector_calls(local, imported) == []


# --- Report limits ------------------------------------------------------------------------

_THREE_SINKS = "ecrecover(a, b, c, d);\necrecover(e, f, g, h);\necrecover(i, j, k, l);\n"


def _report_chars(findings: list[dict[str, str | int]]) -> int:
    return sum(len(str(f["sink_line"])) + len(str(f["context_window"])) for f in findings)


def test_scan_has_no_report_limit_by_default(tmp_path: Path) -> None:
    path = _write(tmp_path, "ecrecover(h, v, r, s);\n" * 2_000)
    assert len(scan_solidity_file(str(path))) == 2_000


@pytest.mark.parametrize("allowed", [3, 4, 1_000])
def test_findings_up_to_the_limit_are_reported(allowed: int, tmp_path: Path) -> None:
    path = _write(tmp_path, _THREE_SINKS)
    assert len(scan_solidity_file(str(path), max_findings=allowed)) == 3


@pytest.mark.parametrize("allowed", [0, 1, 2])
def test_findings_past_the_limit_are_refused(allowed: int, tmp_path: Path) -> None:
    path = _write(tmp_path, _THREE_SINKS)
    with pytest.raises(ScanLimitError, match=f"more than {allowed} findings"):
        scan_solidity_file(str(path), max_findings=allowed)


def test_zero_findings_allowed_passes_a_file_without_sinks(tmp_path: Path) -> None:
    path = _write(tmp_path, "contract A {}\n")
    assert scan_solidity_file(str(path), max_findings=0, max_context_chars=0) == []


def test_two_patterns_on_one_line_count_as_two_findings(tmp_path: Path) -> None:
    path = _write(tmp_path, "ecrecover(h, v, r, s); address(0x05).staticcall(x);\n")
    assert len(scan_solidity_file(str(path), max_findings=2)) == 2
    with pytest.raises(ScanLimitError):
        scan_solidity_file(str(path), max_findings=1)


@pytest.mark.parametrize("window_size", [0, 1, 15])
def test_context_characters_at_the_limit_are_reported(window_size: int, tmp_path: Path) -> None:
    path = _write(tmp_path, _THREE_SINKS)
    total = _report_chars(scan_solidity_file(str(path), window_size=window_size))
    assert total > 0
    limited = scan_solidity_file(str(path), window_size=window_size, max_context_chars=total)
    assert len(limited) == 3


@pytest.mark.parametrize("window_size", [0, 1, 15])
def test_context_characters_one_past_the_limit_are_refused(
    window_size: int, tmp_path: Path
) -> None:
    path = _write(tmp_path, _THREE_SINKS)
    total = _report_chars(scan_solidity_file(str(path), window_size=window_size))
    with pytest.raises(ScanLimitError, match="characters of source"):
        scan_solidity_file(str(path), window_size=window_size, max_context_chars=total - 1)


def test_scan_stops_at_the_first_finding_past_a_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused scan must not first build the whole oversized report."""
    line = "ecrecover(h, v, r, s); // " + "x" * 2_000 + "\n"
    path = _write(tmp_path, line * 400)
    windows_built = 0
    extract = sink_scanner._extract_context_window

    def counting(original_lines: list[str], line_index: int, window_size: int) -> str:
        nonlocal windows_built
        windows_built += 1
        return extract(original_lines, line_index, window_size)

    monkeypatch.setattr(sink_scanner, "_extract_context_window", counting)
    with pytest.raises(ScanLimitError):
        scan_solidity_file(str(path), window_size=200, max_context_chars=1_000_000)
    # Each window here is about 400,000 characters, so the third passes the limit.
    assert windows_built == 3


def test_scan_limit_error_is_a_value_error() -> None:
    assert issubclass(ScanLimitError, ValueError)


# --- The limits themselves -----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "MAX_CALL_SPAN",
        "MAX_EXPRESSION_CHARS",
        "MAX_RECEIVER_CHARS",
        "MAX_SOURCE_CHARS",
        "MAX_WINDOW_SIZE",
        "MAX_FILE_NAME_CHARS",
        "MAX_UNTRUSTED_FINDINGS",
        "MAX_UNTRUSTED_CONTEXT_CHARS",
    ],
)
def test_limit_is_a_positive_whole_number(name: str) -> None:
    value = getattr(limits, name)
    assert type(value) is int
    assert value > 0


def test_limits_leave_room_for_real_source() -> None:
    """Figures measured on the tracked, golden and held-out sources, with headroom."""
    assert limits.MAX_CALL_SPAN >= 10 * 1_310
    assert limits.MAX_EXPRESSION_CHARS >= 3 * 80
    assert limits.MAX_SOURCE_CHARS >= 10 * 58_856
    assert limits.MAX_UNTRUSTED_FINDINGS >= 10 * 16
