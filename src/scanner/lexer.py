"""Prepare Solidity source for pattern matching without moving any character.

Comments are replaced with spaces and, when asked, so are the contents of string
literals. Newlines are kept, so every offset and line number in the result matches
the original file. Standard library only.
"""

from __future__ import annotations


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
