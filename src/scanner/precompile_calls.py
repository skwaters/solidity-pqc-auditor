"""Locate low-level calls whose target is a tracked EVM precompile.

A precompile sink is decided by the call target alone: the second argument of an
assembly ``call`` / ``staticcall`` / ``delegatecall`` / ``callcode``, or the receiver
of a Solidity ``.call`` / ``.staticcall`` / ``.delegatecall``. Other literals on the
line are ignored.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator

# ecrecover, modexp, BN254 add/mul/pairing, BLS12-381 operations, and the
# RIP-7212 secp256r1 verifier.
TRACKED_PRECOMPILES: frozenset[int] = frozenset(
    {0x01, 0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x100}
)

_ASSEMBLY_OPEN = re.compile(
    r'\bassembly\b\s*(?:"[^"\n]*"\s*)?(?:\(\s*"[^"\n]*"(?:\s*,\s*"[^"\n]*")*\s*\)\s*)?\{'
)
_YUL_CALL = re.compile(r"(?<![.\w$])(staticcall|delegatecall|callcode|call)\s*\(")
_MEMBER_CALL = re.compile(r"\.\s*(staticcall|delegatecall|call)\s*(?=[({])")
_CONSTANT = re.compile(
    r"\b(?:address(?:\s+payable)?|uint\d*)\s+"
    r"(?P<modifiers>(?:(?:public|private|internal|constant|immutable)\s+)+)"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<value>[^;{}]+);"
)
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
_HEX_LITERAL = re.compile(r"0[xX][0-9a-fA-F]+")
_DECIMAL_LITERAL = re.compile(r"[0-9]+")
_CAST_OPEN = re.compile(r"(?:address|payable|uint\d*)\s*\(")

_OPENERS = "([{"
_CLOSERS = ")]}"


def canonical_address(value: int) -> str:
    """Format a precompile address as lower-case hex with at least two digits."""
    return f"0x{value:02x}"


def parse_address_value(expression: str) -> int | None:
    """Return the integer behind a literal address expression, else ``None``.

    Accepts hex and decimal literals, optionally wrapped in parentheses or in
    ``address(...)``, ``payable(...)`` and ``uintN(...)`` casts.
    """
    text = expression.strip()
    while text:
        if _HEX_LITERAL.fullmatch(text):
            return int(text, 16)
        if _DECIMAL_LITERAL.fullmatch(text):
            return int(text)
        inner = _unwrap(text)
        if inner is None:
            return None
        text = inner.strip()
    return None


def find_precompile_calls(prepared_source: str) -> list[tuple[int, str]]:
    """Return ``(0-based line index, canonical address)`` for each precompile call.

    Results are in source order. The line is the one holding the call keyword.
    The same address reported twice on one line is returned once.
    """
    constants = _constant_table(prepared_source)
    line_starts = _line_starts(prepared_source)
    hits: list[tuple[int, str]] = []
    for offset, target in _call_targets(prepared_source):
        value = _resolve_target(target, constants)
        if value is not None and value in TRACKED_PRECOMPILES:
            hits.append((offset, canonical_address(value)))

    results: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for offset, pattern in sorted(hits):
        key = (bisect_right(line_starts, offset) - 1, pattern)
        if key not in seen:
            seen.add(key)
            results.append(key)
    return results


def _call_targets(source: str) -> Iterator[tuple[int, str]]:
    """Yield ``(keyword offset, target expression)`` for every low-level call."""
    yield from _yul_call_targets(source)
    yield from _member_call_receivers(source)


def _yul_call_targets(source: str) -> Iterator[tuple[int, str]]:
    """Yield the address argument of each call builtin inside an assembly block."""
    blocks = _assembly_blocks(source)
    for match in _YUL_CALL.finditer(source):
        if not any(start <= match.start() < end for start, end in blocks):
            continue
        arguments = _split_arguments(source, match.end() - 1)
        if arguments is not None and len(arguments) >= 2:
            yield match.start(1), arguments[1]


def _member_call_receivers(source: str) -> Iterator[tuple[int, str]]:
    """Yield the receiver expression of each Solidity ``.call``-style member call."""
    for match in _MEMBER_CALL.finditer(source):
        yield match.start(1), _receiver_before(source, match.start())


def _resolve_target(target: str, constants: dict[str, int]) -> int | None:
    """Resolve a target expression to an address through literals or file constants."""
    value = parse_address_value(target)
    if value is not None:
        return value
    name = target.strip()
    if _IDENTIFIER.fullmatch(name):
        return constants.get(name)
    return None


def _constant_table(source: str) -> dict[str, int]:
    """Map constant and immutable names to their literal address value.

    A name declared more than once with different or non-literal values is left
    out, because the file alone does not say which one a call refers to.
    """
    values: dict[str, set[int | None]] = {}
    for match in _CONSTANT.finditer(source):
        modifiers = match.group("modifiers").split()
        if "constant" not in modifiers and "immutable" not in modifiers:
            continue
        values.setdefault(match.group("name"), set()).add(parse_address_value(match.group("value")))
    table: dict[str, int] = {}
    for name, candidates in values.items():
        if len(candidates) == 1:
            (value,) = candidates
            if value is not None:
                table[name] = value
    return table


def _assembly_blocks(source: str) -> list[tuple[int, int]]:
    """Return ``(start, end)`` offsets of each assembly block body."""
    blocks: list[tuple[int, int]] = []
    for match in _ASSEMBLY_OPEN.finditer(source):
        open_index = match.end() - 1
        close_index = _matching_close(source, open_index)
        blocks.append((open_index, len(source) if close_index is None else close_index))
    return blocks


def _line_starts(source: str) -> list[int]:
    """Offsets where each line begins, split the same way as ``str.splitlines``."""
    starts = [0]
    for line in source.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return starts[:-1] or [0]


def _unwrap(text: str) -> str | None:
    """Strip one layer of parentheses or an address/integer cast around ``text``."""
    if text.startswith("("):
        open_index = 0
    else:
        cast = _CAST_OPEN.match(text)
        if cast is None:
            return None
        open_index = cast.end() - 1
    if _matching_close(text, open_index) != len(text) - 1:
        return None
    return text[open_index + 1 : -1]


def _matching_close(text: str, open_index: int) -> int | None:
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


def _matching_open(text: str, close_index: int) -> int | None:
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


def _split_arguments(text: str, open_index: int) -> list[str] | None:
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


def _receiver_before(text: str, dot_index: int) -> str:
    """Return the expression a member call is made on, or ``""`` if not a simple one.

    Handles a cast or parenthesised expression such as ``address(8)`` and a bare
    identifier such as ``VERIFIER``. A member access such as ``config.VERIFIER``
    is not resolved.
    """
    end = _skip_space_back(text, dot_index - 1)
    if end < 0:
        return ""
    if text[end] == ")":
        open_index = _matching_open(text, end)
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
