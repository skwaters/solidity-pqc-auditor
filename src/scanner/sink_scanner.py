"""Deterministic scanner for quantum-vulnerable cryptographic sinks in Solidity."""

from __future__ import annotations

import re
from pathlib import Path

# Quantum-vulnerable function / library call patterns (name -> compiled regex).
_LIBRARY_PATTERNS: dict[str, re.Pattern[str]] = {
    "ecrecover": re.compile(r"\becrecover\b"),
    "ECDSA.": re.compile(r"\bECDSA\."),
    "SignatureChecker.": re.compile(r"\bSignatureChecker\."),
    "P256.": re.compile(r"\bP256\."),
    "RSA.": re.compile(r"\bRSA\."),
}

_CALL_PATTERN = re.compile(r"\b(?:staticcall|delegatecall|call)\b", re.IGNORECASE)
_HEX_LITERAL_PATTERN = re.compile(r"\b0x([0-9a-fA-F]+)\b")

# EVM precompiles: ecrecover, modexp, bn254, and BLS12-381 ops.
_PRECOMPILE_ADDRESSES: frozenset[int] = frozenset(
    {0x01, 0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11}
)
# RIP-7212 / EIP-7212 secp256r1 verification precompile.
_P256_PRECOMPILE_ADDRESS = 0x100

_VERIFY_NATIVE_PATTERN = re.compile(r"\bverifyNative\b")
_VERIFY_SOLIDITY_PATTERN = re.compile(r"\bverifySolidity\b")
_P256_FUNCTION_VERIFY = re.compile(r"\bfunction\s+verify\s*\(")
_P256_FUNCTION_RECOVERY = re.compile(r"\bfunction\s+recovery\s*\(")
_P256_LIBRARY_PATTERN = re.compile(r"\blibrary\s+P256\b")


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


def _is_precompile_address(hex_digits: str) -> bool:
    """Return True if the hex literal (without 0x) is a tracked precompile address."""
    try:
        value = int(hex_digits, 16)
    except ValueError:
        return False
    return value in _PRECOMPILE_ADDRESSES or value == _P256_PRECOMPILE_ADDRESS


def _find_library_matches(line: str) -> list[str]:
    """Return library/function pattern names matched on a single line."""
    return [name for name, pattern in _LIBRARY_PATTERNS.items() if pattern.search(line)]


def _find_precompile_matches(line: str) -> list[str]:
    """Return precompile address patterns when paired with a low-level call on the line."""
    if not _CALL_PATTERN.search(line):
        return []

    matches: list[str] = []
    for hex_match in _HEX_LITERAL_PATTERN.finditer(line):
        hex_digits = hex_match.group(1)
        if _is_precompile_address(hex_digits):
            matches.append(f"0x{hex_digits}")
    return matches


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
        matches.append("verifyNative")
    if _VERIFY_SOLIDITY_PATTERN.search(line):
        matches.append("verifySolidity")
    if p256_implementation and _P256_FUNCTION_VERIFY.search(line):
        matches.append("P256.verify")
    if p256_implementation and _P256_FUNCTION_RECOVERY.search(line):
        matches.append("P256.recovery")
    return matches


def _scan_line_for_sinks(line: str, *, p256_implementation: bool = False) -> list[str]:
    """Collect all sink pattern labels present on a single (comment-stripped) line."""
    return (
        _find_library_matches(line)
        + _find_p256_matches(line, p256_implementation=p256_implementation)
        + _find_precompile_matches(line)
    )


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
    findings: list[dict[str, str | int]] = []
    for index, stripped_line in enumerate(stripped_lines):
        for matched_pattern in _scan_line_for_sinks(
            stripped_line,
            p256_implementation=p256_implementation,
        ):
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
