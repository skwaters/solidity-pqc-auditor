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
from collections.abc import Iterator

from scanner.assembly import assembly_blocks, yul_calls
from scanner.brackets import matching_close, receiver_before
from scanner.limits import MAX_EXPRESSION_CHARS
from scanner.source_lines import line_index, line_starts
from scanner.statements import Statement, statements

# ecrecover, modexp, BN254 add/mul/pairing, BLS12-381 operations, and the
# RIP-7212 secp256r1 verifier.
TRACKED_PRECOMPILES: frozenset[int] = frozenset(
    {0x01, 0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x100}
)

_MEMBER_CALL = re.compile(r"\.\s*(staticcall|delegatecall|call)\s*(?=[({])")
# A declaration runs from this head to the next ``;``, with no brace in between.
_CONSTANT_HEAD = re.compile(
    r"\b(?:address(?:\s+payable)?|uint\d*)\s+"
    r"(?P<modifiers>(?:(?:public|private|internal|constant|immutable)\s+)+)"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*="
)
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
_HEX_LITERAL = re.compile(r"0[xX][0-9a-fA-F]+")
_DECIMAL_LITERAL = re.compile(r"[0-9]+")
_CAST_OPEN = re.compile(r"(?:address|payable|uint\d*)\s*\(")


def canonical_address(value: int) -> str:
    """Format a precompile address as lower-case hex with at least two digits."""
    return f"0x{value:02x}"


def precompile_patterns() -> tuple[str, ...]:
    """Every ``matched_pattern`` label this module can report, lowest address first."""
    return tuple(canonical_address(address) for address in sorted(TRACKED_PRECOMPILES))


def parse_address_value(expression: str) -> int | None:
    """Return the integer behind a literal address expression, else ``None``.

    Accepts hex and decimal literals, optionally wrapped in parentheses or in
    ``address(...)``, ``payable(...)`` and ``uintN(...)`` casts. An expression
    longer than ``MAX_EXPRESSION_CHARS`` is not resolved.
    """
    text = expression.strip()
    if len(text) > MAX_EXPRESSION_CHARS:
        return None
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


def find_precompile_calls(
    prepared_source: str,
    imported_declarations: str = "",
) -> list[tuple[int, str]]:
    """Return ``(0-based line index, canonical address)`` for each precompile call.

    Results are in source order. The line is the one holding the call keyword.
    The same address reported twice on one line is returned once.

    ``imported_declarations`` holds constant declarations that the file's imports
    make visible (see ``scanner.imports``). A name the file declares itself is
    never taken from there.
    """
    constants = _constant_table(prepared_source)
    if imported_declarations:
        local_names = _declared_names(prepared_source)
        for name, address in _constant_table(imported_declarations).items():
            if name not in local_names:
                constants[name] = address
    starts = line_starts(prepared_source)
    hits: list[tuple[int, str]] = []
    for offset, target in _call_targets(prepared_source):
        value = _resolve_target(target, constants)
        if value is not None and value in TRACKED_PRECOMPILES:
            hits.append((offset, canonical_address(value)))

    results: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for offset, pattern in sorted(hits):
        key = (line_index(starts, offset), pattern)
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
    for start, end in assembly_blocks(source):
        for call in yul_calls(source, start, end):
            if len(call.arguments) >= 2:
                yield call.offset, call.arguments[1]


def _member_call_receivers(source: str) -> Iterator[tuple[int, str]]:
    """Yield the receiver expression of each Solidity ``.call``-style member call."""
    for match in _MEMBER_CALL.finditer(source):
        yield match.start(1), receiver_before(source, match.start())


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
    for statement in _declarations(source):
        match = statement.head
        modifiers = match.group("modifiers").split()
        if "constant" not in modifiers and "immutable" not in modifiers:
            continue
        declared = source[statement.body_start : statement.body_end]
        values.setdefault(match.group("name"), set()).add(parse_address_value(declared))
    table: dict[str, int] = {}
    for name, candidates in values.items():
        if len(candidates) == 1:
            (value,) = candidates
            if value is not None:
                table[name] = value
    return table


def _declared_names(source: str) -> set[str]:
    """Every name the source declares as a constant or immutable, resolved or not."""
    return {statement.head.group("name") for statement in _declarations(source)}


def _declarations(source: str) -> Iterator[Statement]:
    """Every typed declaration with a value: a head, then text up to the next ``;``."""
    return statements(
        source,
        _CONSTANT_HEAD,
        stop_characters=";{}",
        terminator=";",
        allow_empty_body=False,
    )


def _unwrap(text: str) -> str | None:
    """Strip one layer of parentheses or an address/integer cast around ``text``."""
    if text.startswith("("):
        open_index = 0
    else:
        cast = _CAST_OPEN.match(text)
        if cast is None:
            return None
        open_index = cast.end() - 1
    if matching_close(text, open_index) != len(text) - 1:
        return None
    return text[open_index + 1 : -1]
