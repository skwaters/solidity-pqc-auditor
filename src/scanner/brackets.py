"""Bracket matching and argument splitting for prepared Solidity source.

Functions here expect prepared source (comments stripped, strings masked), so
brackets inside comments and strings do not interfere.

A short text is scanned directly. A long text is scanned once into a
``BracketMap`` that is kept and reused, so that asking about many brackets of one
file costs one pass over the file and not one pass per question. Without that, a
file of unclosed or deeply nested brackets takes time that grows with the square
of its size.

A kept map is found by the identity of its text, so a lookup does not read the
text. An equal text held in another string object is compared with the kept
texts once, and is found by identity from then on.

Round, square and curly brackets are treated alike: any closer closes the
innermost open bracket. Standard library only.
"""

from __future__ import annotations

import re
from array import array
from functools import lru_cache

from scanner.limits import MAX_CALL_SPAN, MAX_RECEIVER_CHARS

_OPENERS = "([{"
_CLOSERS = ")]}"
_BRACKET = re.compile(r"[()\[\]{}]")
_OPENER_OR_COMMA = re.compile(r"[(\[{,]")

# Texts up to this length are scanned directly; building a map would cost more.
_DIRECT_SCAN_CHARS = 512


class BracketMap:
    """The matching bracket of every bracket in one text, found in a single pass."""

    def __init__(self, text: str) -> None:
        self._text = text
        partner = array("l", [-1]) * len(text)
        stack: list[int] = []
        for match in _BRACKET.finditer(text):
            index = match.start()
            if match.group() in _OPENERS:
                stack.append(index)
            elif stack:
                open_index = stack.pop()
                partner[open_index] = index
                partner[index] = open_index
        self._partner = partner

    def close_of(self, open_index: int) -> int | None:
        """Index of the bracket that closes the opener at ``open_index``."""
        if not 0 <= open_index < len(self._text) or self._text[open_index] not in _OPENERS:
            return None
        close_index = self._partner[open_index]
        return close_index if close_index >= 0 else None

    def open_of(self, close_index: int) -> int | None:
        """Index of the bracket that opens the closer at ``close_index``."""
        if not 0 <= close_index < len(self._text) or self._text[close_index] not in _CLOSERS:
            return None
        open_index = self._partner[close_index]
        return open_index if open_index >= 0 else None

    def argument_spans(self, open_index: int) -> list[tuple[int, int]] | None:
        """``(start, end)`` of each argument of the call opened at ``open_index``.

        Arguments are separated by commas that are not inside a nested bracket.
        ``None`` when the bracket never closes. The walk jumps over nested
        brackets, so its cost is the number of arguments and not the length.
        """
        close_index = self.close_of(open_index)
        if close_index is None:
            return None
        spans: list[tuple[int, int]] = []
        start = position = open_index + 1
        while True:
            match = _OPENER_OR_COMMA.search(self._text, position, close_index)
            if match is None:
                break
            if match.group() == ",":
                spans.append((start, match.start()))
                start = position = match.end()
            else:
                position = self._partner[match.start()] + 1
        spans.append((start, close_index))
        return spans


# How many texts have their map kept.
KEPT_MAPS = 4

# The texts last asked about, newest first, each with its map. A tuple, replaced
# whole, so that a reader in another thread never sees it half changed.
_recent: tuple[tuple[str, BracketMap], ...] = ()


@lru_cache(maxsize=KEPT_MAPS)
def _map_of_equal_text(text: str) -> BracketMap:
    """The map of ``text`` or of an equal text. The lookup compares whole texts."""
    return BracketMap(text)


def bracket_map(text: str) -> BracketMap:
    """The ``BracketMap`` of ``text``, built once and reused while it stays kept.

    The same string object is found again without reading it. Comparing a long
    text on every lookup made a second scan of an equal text several times
    slower than the first.
    """
    global _recent
    recent = _recent
    for kept_text, kept_map in recent:
        if kept_text is text:
            return kept_map
    found = _map_of_equal_text(text)
    _recent = ((text, found), *recent[: KEPT_MAPS - 1])
    return found


def matching_close(text: str, open_index: int) -> int | None:
    """Index of the bracket that closes the one at ``open_index``, if balanced."""
    if len(text) > _DIRECT_SCAN_CHARS:
        return bracket_map(text).close_of(open_index)
    return scan_matching_close(text, open_index)


def matching_open(text: str, close_index: int) -> int | None:
    """Index of the bracket that opens the one at ``close_index``, if balanced."""
    if len(text) > _DIRECT_SCAN_CHARS:
        return bracket_map(text).open_of(close_index)
    return scan_matching_open(text, close_index)


def argument_spans(text: str, open_index: int) -> list[tuple[int, int]] | None:
    """``(start, end)`` of each argument of a call; ``None`` if it never closes."""
    return bracket_map(text).argument_spans(open_index)


def argument_count(text: str, open_index: int) -> int | None:
    """How many arguments a call has; ``None`` if it never closes.

    ``f()`` counts as one empty argument, as ``split_arguments`` returns ``[""]``.
    """
    spans = argument_spans(text, open_index)
    return None if spans is None else len(spans)


def split_arguments(text: str, open_index: int) -> list[str] | None:
    """Split a call's arguments at top-level commas.

    ``None`` if the call never closes, or if its brackets are more than
    ``MAX_CALL_SPAN`` characters apart.
    """
    if len(text) <= _DIRECT_SCAN_CHARS:
        return scan_split_arguments(text, open_index)
    brackets = bracket_map(text)
    close_index = brackets.close_of(open_index)
    if close_index is None or close_index - open_index > MAX_CALL_SPAN:
        return None
    spans = brackets.argument_spans(open_index)
    return None if spans is None else [text[start:end] for start, end in spans]


def scan_matching_close(text: str, open_index: int) -> int | None:
    """``matching_close`` by a direct scan from ``open_index``."""
    if not 0 <= open_index < len(text) or text[open_index] not in _OPENERS:
        return None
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


def scan_matching_open(text: str, close_index: int) -> int | None:
    """``matching_open`` by a direct scan back from ``close_index``."""
    if not 0 <= close_index < len(text) or text[close_index] not in _CLOSERS:
        return None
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


def scan_split_arguments(text: str, open_index: int) -> list[str] | None:
    """``split_arguments`` by a direct scan from ``open_index``."""
    if not 0 <= open_index < len(text) or text[open_index] not in _OPENERS:
        return None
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
    is not resolved, and neither is a bracketed receiver longer than
    ``MAX_RECEIVER_CHARS``.
    """
    end = _skip_space_back(text, dot_index - 1)
    if end < 0:
        return ""
    if text[end] == ")":
        open_index = matching_open(text, end)
        if open_index is None or end - open_index > MAX_RECEIVER_CHARS:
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
