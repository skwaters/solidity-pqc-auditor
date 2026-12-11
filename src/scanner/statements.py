"""Find statements that start with a known head and run to a terminator.

A pattern such as ``import [^;]*;`` is simple to write as one regular expression,
but it rescans to the end of the file from every ``import`` when no ``;`` follows.
A file made of such heads then takes time that grows with the square of its size.

``statements`` gives the same matches in one pass: the positions of the terminator
characters are collected once, and each head looks up the next one.

Functions here expect prepared source (comments stripped, strings masked).
Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class Statement:
    """One head together with the text up to its terminator.

    Attributes:
        head: The match of the head pattern.
        body_start: Offset just after the head.
        body_end: Offset of the terminator character.
    """

    head: re.Match[str]
    body_start: int
    body_end: int


def statements(
    source: str,
    head: re.Pattern[str],
    *,
    stop_characters: str,
    terminator: str,
    allow_empty_body: bool,
) -> Iterator[Statement]:
    """Yield each ``head`` that is followed by ``terminator`` before any other stop.

    The body is the text between the head and the first character from
    ``stop_characters`` after it. The statement counts when that character is
    ``terminator`` and, unless ``allow_empty_body``, the body is not empty.

    A head that starts inside an earlier statement is skipped, as a regular
    expression search would skip it. This matches what
    ``head + "[^" + stop_characters + "]*" + terminator`` finds with ``finditer``.
    """
    if len(terminator) != 1 or terminator not in stop_characters:
        raise ValueError("terminator must be one of the stop characters")
    stops = [match.start() for match in re.finditer(f"[{re.escape(stop_characters)}]", source)]
    consumed_until = 0
    for match in head.finditer(source):
        if match.start() < consumed_until:
            continue
        position = bisect_left(stops, match.end())
        if position == len(stops):
            # No stop character follows, so no later head can end either.
            return
        stop_index = stops[position]
        if source[stop_index] != terminator:
            continue
        if stop_index == match.end() and not allow_empty_body:
            continue
        yield Statement(head=match, body_start=match.end(), body_end=stop_index)
        consumed_until = stop_index + 1
