"""Locate ERC-1271 ``isValidSignature`` calls that are written in assembly.

Gas-optimised code builds the calldata by hand: it stores the selector
``0x1626ba7e`` in memory and then makes a raw ``call`` or ``staticcall`` whose
input starts at that memory location. The rule follows exactly that link:

1. Inside one assembly block, find each ``mstore(pointer, value)`` whose value is
   the selector.
2. Report a later ``call`` or ``staticcall`` in the same block when its input
   pointer is where the selector's four bytes were stored, and no other
   ``mstore`` to that pointer comes in between.

The selector's four bytes sit at ``pointer`` when the stored word is left-aligned
(``shl(224, 0x1626ba7e)``, a ``bytes4`` variable, or the 32-byte literal). They sit
at ``pointer + 28`` when it is right-aligned (the bare literal ``0x1626ba7e``).

The value may be a literal, a Yul ``let`` variable, or a Solidity variable or
constant declared in the same file, including one set to
``IERC1271.isValidSignature.selector``. A name is resolved to its nearest
declaration above the use, or to the first one below when there is none above.
A constant that another file defines is not resolved.
The selector compared with a return value, returned from an implementation, or
declared and never stored before a call is not reported.

The match is textual, in source order. It does not follow control flow, pointer
arithmetic other than ``add(pointer, 28)``, or selectors built with ``or``.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from scanner.assembly import assembly_blocks, yul_calls
from scanner.brackets import matching_close, split_arguments
from scanner.source_lines import line_index, line_starts

ERC1271_SELECTOR = 0x1626BA7E
"""``bytes4(keccak256("isValidSignature(bytes32,bytes)"))``."""

ERC1271_ASSEMBLY_PATTERN = "isValidSignature"
"""The ``matched_pattern`` label, shared with ERC-1271 calls written in Solidity."""

_SELECTOR_BYTES = 4
_WORD_BYTES = 32
_LEFT_SHIFT_BITS = (_WORD_BYTES - _SELECTOR_BYTES) * 8
_RIGHT_ALIGNED_OFFSET = _WORD_BYTES - _SELECTOR_BYTES

# Index of the input pointer among each builtin's arguments, and its argument count.
_INPUT_POINTER_INDEX = {"staticcall": (2, 6), "call": (3, 7)}

_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
_HEX_LITERAL = re.compile(r"0[xX][0-9a-fA-F]+")
_DECIMAL_LITERAL = re.compile(r"[0-9]+")
_MSTORE = re.compile(r"(?<![.\w$])mstore\s*\(")
_YUL_LET = re.compile(r"\blet\s+(?P<name>[A-Za-z_$][\w$]*)\s*:=\s*")
_SOLIDITY_DECLARATION = re.compile(
    r"\b(?P<type>bytes\d+|uint\d*)\s+"
    r"(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<value>[^;{}]+);"
)
_SELECTOR_MEMBER = re.compile(r"(?:[\w$]+\s*\.\s*)+isValidSignature\s*\.\s*selector")
_CAST = re.compile(r"(?P<type>bytes\d+|uint\d*)\s*\(")


class Alignment(Enum):
    """Where the selector's four bytes sit inside a stored 32-byte word."""

    LEFT = "left"
    RIGHT = "right"


@dataclass(frozen=True)
class _Binding:
    """A name declared at ``offset``; ``alignment`` is ``None`` for any other value."""

    offset: int
    name: str
    alignment: Alignment | None


@dataclass(frozen=True)
class _Store:
    """One ``mstore(pointer, value)``, with the pointer in normal form."""

    offset: int
    pointer: str
    value: str


def find_assembly_erc1271_calls(prepared_source: str) -> list[tuple[int, str]]:
    """Return ``(0-based line index, pattern)`` for each assembly ERC-1271 call.

    The line is the one holding the ``call`` or ``staticcall`` keyword. Results are
    in line order, and a line is reported once.
    """
    bindings = _bindings(prepared_source)
    starts = line_starts(prepared_source)
    lines: set[int] = set()
    for start, end in assembly_blocks(prepared_source):
        stores = _stores(prepared_source, start, end)
        if not stores:
            continue
        for call in yul_calls(prepared_source, start, end):
            pointer = _input_pointer(call.keyword, call.arguments)
            if pointer is None:
                continue
            if _input_starts_with_selector(pointer, call.offset, stores, bindings):
                lines.add(line_index(starts, call.offset))
    return [(line, ERC1271_ASSEMBLY_PATTERN) for line in sorted(lines)]


def selector_alignment(expression: str) -> Alignment | None:
    """Say how a literal expression holds the ERC-1271 selector, if it does.

    Accepts the bare selector, the 32-byte word that starts with it, and
    ``shl(224, 0x1626ba7e)``. Names are not resolved here.
    """
    text = _strip_parentheses(_compact(expression))
    value = _literal_value(text)
    if value is not None:
        if value == ERC1271_SELECTOR:
            return Alignment.RIGHT
        if value == ERC1271_SELECTOR << _LEFT_SHIFT_BITS:
            return Alignment.LEFT
        return None
    arguments = _call_arguments(text, "shl")
    if arguments is not None and len(arguments) == 2:
        shifted = selector_alignment(arguments[1]) is Alignment.RIGHT
        if shifted and _literal_value(arguments[0]) == _LEFT_SHIFT_BITS:
            return Alignment.LEFT
    return None


def _input_pointer(keyword: str, arguments: tuple[str, ...]) -> str | None:
    """The argument that says where a call's input starts, or ``None`` if not tracked."""
    shape = _INPUT_POINTER_INDEX.get(keyword)
    if shape is None:
        return None
    index, count = shape
    return arguments[index] if len(arguments) == count else None


def _input_starts_with_selector(
    pointer: str,
    call_offset: int,
    stores: list[_Store],
    bindings: list[_Binding],
) -> bool:
    """True when the selector's four bytes were last stored where the input starts."""
    candidates = (
        (_normalise_pointer(pointer), Alignment.LEFT),
        (_base_of_right_aligned(pointer), Alignment.RIGHT),
    )
    for target, alignment in candidates:
        if target is None:
            continue
        store = _last_store(stores, target, call_offset)
        if store is not None and _alignment_at(store.value, store.offset, bindings) is alignment:
            return True
    return False


def _last_store(stores: list[_Store], pointer: str, before: int) -> _Store | None:
    """The latest store to ``pointer`` that comes before offset ``before``."""
    latest: _Store | None = None
    for store in stores:
        if store.offset < before and store.pointer == pointer:
            latest = store
    return latest


def _alignment_at(expression: str, offset: int, bindings: list[_Binding]) -> Alignment | None:
    """Resolve a stored value, following a name to its nearest declaration above."""
    alignment = selector_alignment(expression)
    if alignment is not None:
        return alignment
    name = _strip_parentheses(_compact(expression))
    if _IDENTIFIER.fullmatch(name) is None:
        return None
    declared = [binding for binding in bindings if binding.name == name]
    above = [binding for binding in declared if binding.offset < offset]
    if above:
        return above[-1].alignment
    # A contract-level constant may be declared below the function that uses it.
    return declared[0].alignment if declared else None


def _stores(source: str, start: int, end: int) -> list[_Store]:
    """Every two-argument ``mstore`` between ``start`` and ``end``, in source order."""
    stores: list[_Store] = []
    for match in _MSTORE.finditer(source, start, end):
        arguments = split_arguments(source, match.end() - 1)
        if arguments is None or len(arguments) != 2:
            continue
        pointer = _normalise_pointer(arguments[0])
        if pointer is not None:
            stores.append(_Store(offset=match.start(), pointer=pointer, value=arguments[1]))
    return stores


def _bindings(source: str) -> list[_Binding]:
    """Every Yul ``let`` and typed Solidity declaration with a value, in source order."""
    bindings: list[_Binding] = []
    for match in _YUL_LET.finditer(source):
        expression = _yul_expression(source, match.end())
        bindings.append(
            _Binding(
                offset=match.start(),
                name=match.group("name"),
                alignment=selector_alignment(expression),
            )
        )
    for match in _SOLIDITY_DECLARATION.finditer(source):
        bindings.append(
            _Binding(
                offset=match.start(),
                name=match.group("name"),
                alignment=_declared_alignment(match.group("type"), match.group("value")),
            )
        )
    return sorted(bindings, key=lambda binding: binding.offset)


def _declared_alignment(type_name: str, value: str) -> Alignment | None:
    """How a Solidity variable of ``type_name`` set to ``value`` holds the selector.

    Inside assembly a ``bytesN`` value is left-aligned and a ``uintN`` value is
    right-aligned, whatever the literal looks like.
    """
    text = _strip_parentheses(_compact(value))
    cast = _CAST.match(text)
    if cast is not None and matching_close(text, cast.end() - 1) == len(text) - 1:
        return _declared_alignment(cast.group("type"), text[cast.end() : -1])
    if _SELECTOR_MEMBER.fullmatch(text):
        return Alignment.LEFT if type_name.startswith("bytes") else None
    literal = _literal_value(text)
    if literal is None:
        return None
    if type_name.startswith("bytes"):
        width = int(type_name[len("bytes") :])
        padded = ERC1271_SELECTOR << ((width - _SELECTOR_BYTES) * 8) if width >= 4 else None
        return Alignment.LEFT if literal == padded else None
    return selector_alignment(text)


def _yul_expression(source: str, offset: int) -> str:
    """The Yul expression that starts at ``offset``: a literal, a name, or one call."""
    token = re.compile(r"\s*([A-Za-z_$0-9][\w$.]*)").match(source, offset)
    if token is None:
        return ""
    end = token.end()
    after = re.compile(r"\s*\(").match(source, end)
    if after is not None:
        close = matching_close(source, after.end() - 1)
        if close is not None:
            end = close + 1
    return source[token.start(1) : end]


def _normalise_pointer(expression: str) -> str | None:
    """Put a pointer in a form that compares equal however it is spaced or written."""
    text = _strip_parentheses(_compact(expression))
    if not text:
        return None
    value = _literal_value(text)
    return text if value is None else str(value)


def _base_of_right_aligned(expression: str) -> str | None:
    """The pointer ``p`` when ``expression`` is ``p + 28``, in normal form."""
    text = _strip_parentheses(_compact(expression))
    value = _literal_value(text)
    if value is not None:
        base = value - _RIGHT_ALIGNED_OFFSET
        return str(base) if base >= 0 else None
    arguments = _call_arguments(text, "add")
    if arguments is None or len(arguments) != 2:
        return None
    first, second = arguments
    if _literal_value(second) == _RIGHT_ALIGNED_OFFSET:
        return _normalise_pointer(first)
    if _literal_value(first) == _RIGHT_ALIGNED_OFFSET:
        return _normalise_pointer(second)
    return None


def _call_arguments(text: str, function: str) -> list[str] | None:
    """Arguments of ``function(...)`` when ``text`` is exactly that call."""
    prefix = f"{function}("
    if not text.startswith(prefix):
        return None
    open_index = len(prefix) - 1
    if matching_close(text, open_index) != len(text) - 1:
        return None
    return split_arguments(text, open_index)


def _literal_value(text: str) -> int | None:
    """The integer behind a hex or decimal literal, else ``None``."""
    compact = _compact(text)
    if _HEX_LITERAL.fullmatch(compact):
        return int(compact, 16)
    if _DECIMAL_LITERAL.fullmatch(compact):
        return int(compact)
    return None


def _compact(text: str) -> str:
    """Remove all whitespace."""
    return "".join(text.split())


def _strip_parentheses(text: str) -> str:
    """Remove parentheses that wrap the whole of ``text``."""
    while text.startswith("(") and matching_close(text, 0) == len(text) - 1:
        text = text[1:-1]
    return text
