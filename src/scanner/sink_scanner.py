"""Deterministic scanner for quantum-vulnerable cryptographic sinks in Solidity."""

from __future__ import annotations

import re
from pathlib import Path

from scanner.assembly_selector_calls import find_assembly_selector_calls
from scanner.indirect_calls import find_indirect_signature_calls, indirect_patterns
from scanner.library_calls import find_library_calls, library_patterns
from scanner.precompile_calls import find_precompile_calls, precompile_patterns

ECRECOVER_LABEL = "ecrecover"
VERIFY_NATIVE_LABEL = "verifyNative"
VERIFY_SOLIDITY_LABEL = "verifySolidity"
P256_VERIFY_LABEL = "P256.verify"
P256_RECOVERY_LABEL = "P256.recovery"

# Labels for P-256 verification functions that a file defines itself.
P256_IMPLEMENTATION_LABELS: tuple[str, ...] = (
    VERIFY_NATIVE_LABEL,
    VERIFY_SOLIDITY_LABEL,
    P256_VERIFY_LABEL,
    P256_RECOVERY_LABEL,
)

_ECRECOVER_PATTERN = re.compile(r"\becrecover\b")

_VERIFY_NATIVE_PATTERN = re.compile(r"\bverifyNative\b")
_VERIFY_SOLIDITY_PATTERN = re.compile(r"\bverifySolidity\b")
_P256_FUNCTION_VERIFY = re.compile(r"\bfunction\s+verify\s*\(")
_P256_FUNCTION_RECOVERY = re.compile(r"\bfunction\s+recovery\s*\(")
_P256_LIBRARY_PATTERN = re.compile(r"\blibrary\s+P256\b")


def scanner_patterns() -> tuple[str, ...]:
    """Every ``matched_pattern`` label a scan can report, each listed once.

    The order follows the order in which ``scan_solidity_file`` reports labels on
    one line. Assembly selector calls reuse the indirect-call labels.
    """
    return (
        ECRECOVER_LABEL,
        *library_patterns(),
        *indirect_patterns(),
        *P256_IMPLEMENTATION_LABELS,
        *precompile_patterns(),
    )


def strip_solidity_comments(source: str) -> str:
    """Remove `//` and `/* */` comments while preserving original line numbers.

    Comment characters are replaced with spaces; newlines inside block comments
    are kept so subsequent line indices still match the original file.
    String literals are left intact so comment markers inside them are ignored.
    """
    return _transform_source(source, mask_strings=False)


def mask_string_literals(source: str) -> str:
    """Replace string literal contents with spaces, preserving quotes and newlines."""
    return _transform_source(source, mask_strings=True)


def prepare_source_for_scan(source: str) -> str:
    """Strip comments and mask strings so sink patterns only match executable code."""
    return _transform_source(source, mask_strings=True)


def _transform_source(source: str, *, mask_strings: bool) -> str:
    """Shared lexer that strips comments and optionally blanks string interiors."""
    result: list[str] = []
    i = 0
    length = len(source)
    in_block_comment = False
    string_delimiter: str | None = None

    while i < length:
        char = source[i]
        next_char = source[i + 1] if i + 1 < length else ""

        if in_block_comment:
            if char == "*" and next_char == "/":
                result.append("  ")
                i += 2
                in_block_comment = False
                continue
            result.append("\n" if char == "\n" else " ")
            i += 1
            continue

        if string_delimiter is not None:
            if char == "\\" and i + 1 < length:
                if mask_strings:
                    result.extend([" ", " "])
                else:
                    result.extend([char, source[i + 1]])
                i += 2
                continue
            if char == string_delimiter:
                result.append(char)
                string_delimiter = None
                i += 1
                continue
            if mask_strings:
                result.append("\n" if char == "\n" else " ")
            else:
                result.append(char)
            i += 1
            continue

        if char in {'"', "'"}:
            string_delimiter = char
            result.append(char)
            i += 1
            continue

        if char == "/" and next_char == "/":
            i = _consume_line_comment(source, i, result)
            continue

        if char == "/" and next_char == "*":
            result.append("  ")
            i += 2
            in_block_comment = True
            continue

        result.append(char)
        i += 1

    return "".join(result)


def _consume_line_comment(source: str, start: int, result: list[str]) -> int:
    """Replace a `//` comment with spaces up to (but not including) the newline."""
    i = start
    while i < len(source) and source[i] != "\n":
        result.append(" ")
        i += 1
    return i


def _find_ecrecover_matches(line: str) -> list[str]:
    """Return the ``ecrecover`` label when the builtin appears on the line."""
    return [ECRECOVER_LABEL] if _ECRECOVER_PATTERN.search(line) else []


def _group_by_line(matches: list[tuple[int, str]]) -> dict[int, list[str]]:
    """Group ``(0-based line index, pattern)`` pairs by line, keeping their order.

    A pattern that two finders report on one line is kept once.
    """
    by_line: dict[int, list[str]] = {}
    for line_index, pattern in matches:
        patterns = by_line.setdefault(line_index, [])
        if pattern not in patterns:
            patterns.append(pattern)
    return by_line


def _extract_context_window(
    original_lines: list[str],
    line_index: int,
    window_size: int,
) -> str:
    """Slice ``window_size`` lines before and after ``line_index`` (0-based)."""
    start = max(0, line_index - window_size)
    end = min(len(original_lines), line_index + window_size + 1)
    return "".join(original_lines[start:end])


def _is_p256_implementation(prepared_source: str) -> bool:
    """Return True when the prepared source is an OpenZeppelin-style P256 library."""
    return _P256_LIBRARY_PATTERN.search(prepared_source) is not None


def _find_p256_matches(line: str, *, p256_implementation: bool) -> list[str]:
    """Return P256 verification labels present on a comment-stripped line."""
    matches: list[str] = []
    if _VERIFY_NATIVE_PATTERN.search(line):
        matches.append(VERIFY_NATIVE_LABEL)
    if _VERIFY_SOLIDITY_PATTERN.search(line):
        matches.append(VERIFY_SOLIDITY_LABEL)
    if p256_implementation and _P256_FUNCTION_VERIFY.search(line):
        matches.append(P256_VERIFY_LABEL)
    if p256_implementation and _P256_FUNCTION_RECOVERY.search(line):
        matches.append(P256_RECOVERY_LABEL)
    return matches


def _scan_line_for_sinks(line: str, *, p256_implementation: bool = False) -> list[str]:
    """Collect P256 implementation labels present on a single (comment-stripped) line.

    Library, indirect, assembly selector and precompile calls can span lines, so they are
    located on the whole source and merged in ``scan_solidity_file``.
    """
    return _find_p256_matches(line, p256_implementation=p256_implementation)


def scan_solidity_file(file_path: str, window_size: int = 15) -> list[dict[str, str | int]]:
    """Scan a Solidity file for quantum-vulnerable cryptographic sinks.

    Args:
        file_path: Path to a ``.sol`` source file.
        window_size: Number of lines of context before and after each match.

    Returns:
        A list of match dictionaries with keys ``file_path``, ``line_number``,
        ``matched_pattern``, ``sink_line``, and ``context_window``.
    """
    path = Path(file_path)
    source = path.read_text(encoding="utf-8")
    original_lines = source.splitlines(keepends=True)
    stripped_source = prepare_source_for_scan(source)
    stripped_lines = stripped_source.splitlines(keepends=True)

    # splitlines(keepends=True) drops a trailing empty line if source ends without
    # a newline; pad so indices stay aligned with original_lines.
    while len(stripped_lines) < len(original_lines):
        stripped_lines.append("")

    p256_implementation = _is_p256_implementation(stripped_source)
    library_matches = _group_by_line(find_library_calls(stripped_source))
    indirect_matches = _group_by_line(
        find_indirect_signature_calls(stripped_source, strip_solidity_comments(source))
        + find_assembly_selector_calls(stripped_source)
    )
    precompile_matches = _group_by_line(find_precompile_calls(stripped_source))
    findings: list[dict[str, str | int]] = []
    for index, stripped_line in enumerate(stripped_lines):
        line_matches = (
            _find_ecrecover_matches(stripped_line)
            + library_matches.get(index, [])
            + indirect_matches.get(index, [])
            + _scan_line_for_sinks(stripped_line, p256_implementation=p256_implementation)
            + precompile_matches.get(index, [])
        )
        for matched_pattern in line_matches:
            findings.append(
                {
                    "file_path": str(path),
                    "line_number": index + 1,
                    "matched_pattern": matched_pattern,
                    "sink_line": original_lines[index].rstrip("\n\r"),
                    "context_window": _extract_context_window(original_lines, index, window_size),
                }
            )
    return findings
