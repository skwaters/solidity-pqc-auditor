"""Bracket matching and argument splitting for prepared Solidity source.

Functions here expect prepared source (comments stripped, strings masked), so
brackets inside comments and strings do not interfere. Standard library only.
"""

from __future__ import annotations

_OPENERS = "([{"
_CLOSERS = ")]}"


def matching_close(text: str, open_index: int) -> int | None:
    """Index of the bracket that closes the one at ``open_index``, if balanced."""
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
            if depth == 0:
                return index
    return None


def matching_open(text: str, close_index: int) -> int | None:
    """Index of the bracket that opens the one at ``close_index``, if balanced."""
    depth = 0
    for index in range(close_index, -1, -1):
        char = text[index]
        if char in _CLOSERS:
            depth += 1
        elif char in _OPENERS:
            depth -= 1
            if depth == 0:
                return index
    return None


def split_arguments(text: str, open_index: int) -> list[str] | None:
    """Split a call's arguments at top-level commas; ``None`` if it never closes."""
    arguments: list[str] = []
    depth = 0
    start = open_index + 1
    for index in range(open_index, len(text)):
        char = text[index]
        if char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
            if depth == 0:
                arguments.append(text[start:index])
                return arguments
        elif char == "," and depth == 1:
            arguments.append(text[start:index])
            start = index + 1
    return None


def _skip_space_back(text: str, index: int) -> int:
    while index >= 0 and text[index].isspace():
        index -= 1
    return index


def _skip_identifier_back(text: str, index: int) -> int:
    while index >= 0 and (text[index].isalnum() or text[index] in "_$"):
        index -= 1
    return index


def receiver_before(text: str, dot_index: int) -> str:
    """Return the expression a member call is made on, or ``""`` if not a simple one.

    Handles a cast or parenthesised expression such as ``address(8)`` and a bare
    identifier such as ``VERIFIER``. A member access such as ``config.VERIFIER``
    is not resolved.
    """
    end = _skip_space_back(text, dot_index - 1)
    if end < 0:
        return ""
    if text[end] == ")":
        open_index = matching_open(text, end)
        if open_index is None:
            return ""
        name_end = _skip_space_back(text, open_index - 1)
        name_start = _skip_identifier_back(text, name_end) + 1
        start = name_start if name_start <= name_end else open_index
        return text[start : end + 1]
    start = _skip_identifier_back(text, end) + 1
    before = _skip_space_back(text, start - 1)
    if before >= 0 and text[before] == ".":
        return ""
    return text[start : end + 1]
