"""Locate signature-checking calls that are written in assembly.

Gas-optimised code builds the calldata by hand: it stores a function selector in
memory and then makes a raw ``call`` or ``staticcall`` whose input starts at that
memory location. The rule follows exactly that link, for the selectors listed in
``scanner.signature_functions`` (ERC-1271 ``isValidSignature``, ERC-20 and ERC-721
permits, and Permit2):

1. Inside one assembly block, find each ``mstore(pointer, value)`` whose value is
   one of those selectors.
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
A constant that an import makes visible is resolved when the caller passes its
declaration in (see ``scanner.imports``). ``Interface.permit.selector`` is not
resolved, because several permit functions share that name.
A selector compared with a return value, returned from an implementation, or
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
from scanner.signature_functions import PATTERN_BY_SELECTOR
from scanner.source_lines import line_index, line_starts

ERC1271_SELECTOR = 0x1626BA7E
"""``bytes4(keccak256("isValidSignature(bytes32,bytes)"))``."""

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
class SelectorWord:
    """A 32-byte word that holds a tracked selector."""

    selector: int
    alignment: Alignment


@dataclass(frozen=True)
class _Binding:
    """A name declared at ``offset``; ``word`` is ``None`` for any other value."""

    offset: int
    name: str
    word: SelectorWord | None


@dataclass(frozen=True)
class _Store:
    """One ``mstore(pointer, value)``, with the pointer in normal form."""

    offset: int
    pointer: str
    value: str


def find_assembly_selector_calls(
    prepared_source: str,
    imported_declarations: str = "",
) -> list[tuple[int, str]]:
    """Return ``(0-based line index, pattern)`` for each assembly signature call.

    The line is the one holding the ``call`` or ``staticcall`` keyword. Results are
    in line order, and a pattern is reported once per line.

    ``imported_declarations`` holds constant declarations that the file's imports
    make visible. A name is looked up there only when the file does not declare it.
    """
    bindings = _bindings(prepared_source)
    imported = _bindings(imported_declarations) if imported_declarations else []
    starts = line_starts(prepared_source)
    hits: set[tuple[int, str]] = set()
    for start, end in assembly_blocks(prepared_source):
        stores = _stores(prepared_source, start, end)
        if not stores:
            continue
        for call in yul_calls(prepared_source, start, end):
            pointer = _input_pointer(call.keyword, call.arguments)
            if pointer is None:
                continue
            selector = _selector_at_input(pointer, call.offset, stores, bindings, imported)
            if selector is not None:
                hits.add((line_index(starts, call.offset), PATTERN_BY_SELECTOR[selector]))
    return sorted(hits)


def selector_word(expression: str) -> SelectorWord | None:
    """Say which tracked selector a literal expression holds, and how, if it does.

    Accepts a bare selector, the 32-byte word that starts with one, and
    ``shl(224, selector)``. Names are not resolved here.
    """
    text = _strip_parentheses(_compact(expression))
    value = _literal_value(text)
    if value is not None:
        if value in PATTERN_BY_SELECTOR:
            return SelectorWord(value, Alignment.RIGHT)
        return _left_aligned(value, _WORD_BYTES)
    arguments = _call_arguments(text, "shl")
    if arguments is not None and len(arguments) == 2:
        shifted = selector_word(arguments[1])
        if (
            shifted is not None
            and shifted.alignment is Alignment.RIGHT
            and _literal_value(arguments[0]) == _LEFT_SHIFT_BITS
        ):
            return SelectorWord(shifted.selector, Alignment.LEFT)
    return None


def _left_aligned(value: int, width_bytes: int) -> SelectorWord | None:
    """Read ``value`` as ``width_bytes`` bytes that start with a tracked selector."""
    if width_bytes < _SELECTOR_BYTES:
        return None
    selector, rest = divmod(value, 1 << ((width_bytes - _SELECTOR_BYTES) * 8))
    if rest == 0 and selector in PATTERN_BY_SELECTOR:
        return SelectorWord(selector, Alignment.LEFT)
    return None


def _input_pointer(keyword: str, arguments: tuple[str, ...]) -> str | None:
    """The argument that says where a call's input starts, or ``None`` if not tracked."""
    shape = _INPUT_POINTER_INDEX.get(keyword)
    if shape is None:
        return None
    index, count = shape
    return arguments[index] if len(arguments) == count else None


def _selector_at_input(
    pointer: str,
    call_offset: int,
    stores: list[_Store],
    bindings: list[_Binding],
    imported: list[_Binding],
) -> int | None:
    """The tracked selector whose four bytes were last stored where the input starts."""
    candidates = (
        (_normalise_pointer(pointer), Alignment.LEFT),
        (_base_of_right_aligned(pointer), Alignment.RIGHT),
    )
    for target, alignment in candidates:
        if target is None:
            continue
        store = _last_store(stores, target, call_offset)
        if store is None:
            continue
        word = _word_at(store.value, store.offset, bindings, imported)
        if word is not None and word.alignment is alignment:
            return word.selector
    return None


def _last_store(stores: list[_Store], pointer: str, before: int) -> _Store | None:
    """The latest store to ``pointer`` that comes before offset ``before``."""
    latest: _Store | None = None
    for store in stores:
        if store.offset < before and store.pointer == pointer:
            latest = store
    return latest


def _word_at(
    expression: str,
    offset: int,
    bindings: list[_Binding],
    imported: list[_Binding],
) -> SelectorWord | None:
    """Resolve a stored value, following a name to its nearest declaration above.

    A name the file does not declare is looked up among the imported constants. It
    resolves there only when every imported declaration of it holds the same word.
    """
    word = selector_word(expression)
    if word is not None:
        return word
    name = _strip_parentheses(_compact(expression))
    if _IDENTIFIER.fullmatch(name) is None:
        return None
    declared = [binding for binding in bindings if binding.name == name]
    above = [binding for binding in declared if binding.offset < offset]
    if above:
        return above[-1].word
    # A contract-level constant may be declared below the function that uses it.
    if declared:
        return declared[0].word
    words = {binding.word for binding in imported if binding.name == name}
    return next(iter(words)) if len(words) == 1 else None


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
                word=selector_word(expression),
            )
        )
    for match in _SOLIDITY_DECLARATION.finditer(source):
        bindings.append(
            _Binding(
                offset=match.start(),
                name=match.group("name"),
                word=_declared_word(match.group("type"), match.group("value")),
            )
        )
    return sorted(bindings, key=lambda binding: binding.offset)


def _declared_word(type_name: str, value: str) -> SelectorWord | None:
    """How a Solidity variable of ``type_name`` set to ``value`` holds a selector.

    Inside assembly a ``bytesN`` value is left-aligned and a ``uintN`` value is
    right-aligned, whatever the literal looks like.
    """
    text = _strip_parentheses(_compact(value))
    cast = _CAST.match(text)
    if cast is not None and matching_close(text, cast.end() - 1) == len(text) - 1:
        return _declared_word(cast.group("type"), text[cast.end() : -1])
    is_bytes = type_name.startswith("bytes")
    if _SELECTOR_MEMBER.fullmatch(text):
        return SelectorWord(ERC1271_SELECTOR, Alignment.LEFT) if is_bytes else None
    literal = _literal_value(text)
    if literal is None:
        return None
    if is_bytes:
        return _left_aligned(literal, int(type_name[len("bytes") :]))
    return selector_word(text)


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
