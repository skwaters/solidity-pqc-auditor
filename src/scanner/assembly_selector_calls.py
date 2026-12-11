"""Locate signature-checking calls that are written in assembly.

Gas-optimised code builds the calldata by hand: it stores a function selector in
memory and then makes a raw ``call`` or ``staticcall`` whose input starts at that
memory location. The rule follows exactly that link, for the selectors listed in
``scanner.signature_functions`` (ERC-1271 ``isValidSignature``, ERC-20 and ERC-721
permits, and Permit2):

1. Inside one assembly block, find each ``mstore(pointer, value)`` whose value is
   one of those selectors followed only by zero bytes.
2. Report a later ``call`` or ``staticcall`` in the same block when its input
   starts where the selector's four bytes were stored, and no other ``mstore``
   in between writes over those bytes.

Where the four bytes sit depends on the stored 32-byte word. They are at
``pointer`` when the word is left-aligned (``shl(224, 0x1626ba7e)``, a ``bytes4``
variable, or the 32-byte literal), and at ``pointer + 28`` when it is right-aligned
(the bare literal ``0x1626ba7e``). They can also be in between: after
``mstore(m, 0xd505accf000000000000000000000000)`` the selector is followed by 12
zero bytes, so it starts at ``m + 16``.

A memory position is a base plus a constant number of bytes. ``m``,
``add(m, 0x10)`` and ``add(0x10, m)`` share the base ``m``, and literal pointers
such as ``0x1c`` share one base. Positions with different bases are never compared.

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
arithmetic other than ``add`` with a literal, or selectors built with ``or``.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass

from scanner.assembly import assembly_blocks, yul_calls
from scanner.brackets import matching_close, split_arguments
from scanner.limits import MAX_EXPRESSION_CHARS
from scanner.signature_functions import PATTERN_BY_SELECTOR
from scanner.source_lines import line_index, line_starts
from scanner.statements import statements

ERC1271_SELECTOR = 0x1626BA7E
"""``bytes4(keccak256("isValidSignature(bytes32,bytes)"))``."""

_SELECTOR_BYTES = 4
_WORD_BYTES = 32

LEFT_ALIGNED_OFFSET = 0
"""Offset of a selector that starts the stored word."""

RIGHT_ALIGNED_OFFSET = _WORD_BYTES - _SELECTOR_BYTES
"""Offset of a selector that ends the stored word."""

# Index of the input pointer among each builtin's arguments, and its argument count.
_INPUT_POINTER_INDEX = {"staticcall": (2, 6), "call": (3, 7)}

_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
_HEX_LITERAL = re.compile(r"0[xX][0-9a-fA-F]+")
_DECIMAL_LITERAL = re.compile(r"[0-9]+")
_MSTORE = re.compile(r"(?<![.\w$])mstore\s*\(")
_YUL_LET = re.compile(r"\blet\s+(?P<name>[A-Za-z_$][\w$]*)\s*:=\s*")
# A declaration runs from this head to the next ``;``, with no brace in between.
_SOLIDITY_DECLARATION_HEAD = re.compile(
    r"\b(?P<type>bytes\d+|uint\d*)\s+"
    r"(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*="
)
_YUL_TOKEN = re.compile(r"\s*([A-Za-z_$0-9][\w$.]*)")
_OPEN_PARENTHESIS = re.compile(r"\s*\(")
_SELECTOR_MEMBER = re.compile(r"(?:[\w$]+\s*\.\s*)+isValidSignature\s*\.\s*selector")
_CAST = re.compile(r"(?P<type>bytes\d+|uint\d*)\s*\(")


@dataclass(frozen=True)
class SelectorWord:
    """A 32-byte word that holds a tracked selector followed only by zero bytes.

    Attributes:
        selector: The four-byte selector as an integer.
        offset: Index of the selector's first byte in the word, from 0 to 28.
    """

    selector: int
    offset: int


@dataclass(frozen=True)
class _Binding:
    """A name declared at ``offset``; ``word`` is ``None`` for any other value."""

    offset: int
    name: str
    word: SelectorWord | None


@dataclass(frozen=True)
class _Location:
    """A memory position: ``delta`` bytes past ``base``.

    ``base`` is an expression with whitespace removed, or ``""`` when the position
    is a literal address.
    """

    base: str
    delta: int


@dataclass(frozen=True)
class _Store:
    """One ``mstore(pointer, value)`` at source offset ``offset``."""

    offset: int
    location: _Location
    value: str


class _Stores:
    """The stores of one assembly block, looked up by the place they write to."""

    def __init__(self, stores: list[_Store]) -> None:
        self._offsets: dict[_Location, list[int]] = {}
        self._stores: dict[_Location, list[_Store]] = {}
        for store in stores:
            self._offsets.setdefault(store.location, []).append(store.offset)
            self._stores.setdefault(store.location, []).append(store)

    def __bool__(self) -> bool:
        return bool(self._stores)

    def last_over(self, target: _Location, before: int) -> _Store | None:
        """The latest store before offset ``before`` that writes a selector byte at ``target``.

        A store writes 32 bytes from its own position, so the ones that matter
        start between 31 bytes below ``target`` and 3 bytes above it.
        """
        latest: _Store | None = None
        for delta in range(target.delta - _WORD_BYTES + 1, target.delta + _SELECTOR_BYTES):
            place = _Location(target.base, delta)
            offsets = self._offsets.get(place)
            if offsets is None:
                continue
            index = bisect_left(offsets, before) - 1
            if index >= 0 and (latest is None or offsets[index] > latest.offset):
                latest = self._stores[place][index]
        return latest


class _Bindings:
    """Declared names, looked up by name."""

    def __init__(self, bindings: list[_Binding]) -> None:
        self._by_name: dict[str, list[_Binding]] = {}
        self._offsets: dict[str, list[int]] = {}
        for binding in sorted(bindings, key=lambda item: item.offset):
            self._by_name.setdefault(binding.name, []).append(binding)
            self._offsets.setdefault(binding.name, []).append(binding.offset)

    def nearest(self, name: str, offset: int) -> tuple[bool, SelectorWord | None]:
        """Whether ``name`` is declared, and the word of its nearest declaration.

        The nearest declaration is the last one above ``offset``, or the first one
        in the file when none is above. A contract-level constant may be declared
        below the function that uses it.
        """
        declared = self._by_name.get(name)
        if not declared:
            return False, None
        index = bisect_left(self._offsets[name], offset) - 1
        return True, declared[max(index, 0)].word

    def agreed(self, name: str) -> SelectorWord | None:
        """The word every declaration of ``name`` holds, when they all hold the same one."""
        words = {binding.word for binding in self._by_name.get(name, [])}
        return next(iter(words)) if len(words) == 1 else None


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
    bindings = _Bindings(_bindings(prepared_source))
    imported = _Bindings(_bindings(imported_declarations) if imported_declarations else [])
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

    Accepts a literal that is a tracked selector followed by any number of zero
    bytes, and ``shl(bits, literal)`` for a whole number of bytes that keeps the
    selector inside the word. Names are not resolved here, and neither is an
    expression longer than ``MAX_EXPRESSION_CHARS``.
    """
    if len(expression) > MAX_EXPRESSION_CHARS:
        return None
    text = _strip_parentheses(_compact(expression))
    value = _literal_value(text)
    if value is not None:
        return _word_from_value(value)
    arguments = _call_arguments(text, "shl")
    if arguments is not None and len(arguments) == 2:
        bits = _literal_value(arguments[0])
        shifted = selector_word(arguments[1])
        if shifted is not None and bits is not None and bits % 8 == 0:
            offset = shifted.offset - bits // 8
            if offset >= LEFT_ALIGNED_OFFSET:
                return SelectorWord(shifted.selector, offset)
    return None


def _word_from_value(value: int) -> SelectorWord | None:
    """Read a 32-byte word as a tracked selector followed only by zero bytes.

    ``None`` when the word is anything else, or when it could be read as two
    different tracked selectors.
    """
    if value >= 1 << (_WORD_BYTES * 8):
        return None
    words: list[SelectorWord] = []
    for trailing_zero_bytes in range(RIGHT_ALIGNED_OFFSET + 1):
        selector, rest = divmod(value, 1 << (trailing_zero_bytes * 8))
        if rest:
            break
        if selector in PATTERN_BY_SELECTOR:
            words.append(SelectorWord(selector, RIGHT_ALIGNED_OFFSET - trailing_zero_bytes))
    return words[0] if len(words) == 1 else None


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
    stores: _Stores,
    bindings: _Bindings,
    imported: _Bindings,
) -> int | None:
    """The tracked selector whose four bytes were last stored where the input starts.

    The last store before the call that writes any of the four bytes at the input
    start decides: it must hold a tracked selector at exactly that position.
    """
    target = _location(pointer)
    if target is None:
        return None
    store = stores.last_over(target, call_offset)
    if store is None:
        return None
    word = _word_at(store.value, store.offset, bindings, imported)
    if word is not None and word.offset == target.delta - store.location.delta:
        return word.selector
    return None


def _word_at(
    expression: str,
    offset: int,
    bindings: _Bindings,
    imported: _Bindings,
) -> SelectorWord | None:
    """Resolve a stored value, following a name to its nearest declaration above.

    A name the file does not declare is looked up among the imported constants. It
    resolves there only when every imported declaration of it holds the same word.
    """
    if len(expression) > MAX_EXPRESSION_CHARS:
        return None
    word = selector_word(expression)
    if word is not None:
        return word
    name = _strip_parentheses(_compact(expression))
    if _IDENTIFIER.fullmatch(name) is None:
        return None
    declared, declared_word = bindings.nearest(name, offset)
    return declared_word if declared else imported.agreed(name)


def _stores(source: str, start: int, end: int) -> _Stores:
    """Every two-argument ``mstore`` between ``start`` and ``end``."""
    stores: list[_Store] = []
    for match in _MSTORE.finditer(source, start, end):
        arguments = split_arguments(source, match.end() - 1)
        if arguments is None or len(arguments) != 2:
            continue
        location = _location(arguments[0])
        if location is not None:
            stores.append(_Store(offset=match.start(), location=location, value=arguments[1]))
    return _Stores(stores)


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
    declarations = statements(
        source,
        _SOLIDITY_DECLARATION_HEAD,
        stop_characters=";{}",
        terminator=";",
        allow_empty_body=False,
    )
    for statement in declarations:
        match = statement.head
        word: SelectorWord | None = None
        if statement.body_end - statement.body_start <= MAX_EXPRESSION_CHARS:
            value = source[statement.body_start : statement.body_end]
            word = _declared_word(match.group("type"), value)
        bindings.append(_Binding(offset=match.start(), name=match.group("name"), word=word))
    return sorted(bindings, key=lambda binding: binding.offset)


def _declared_word(type_name: str, value: str) -> SelectorWord | None:
    """How a Solidity variable of ``type_name`` set to ``value`` holds a selector.

    Inside assembly a ``bytesN`` value is left-aligned in the word and a ``uintN``
    value is right-aligned, whatever the literal looks like.
    """
    text = _strip_parentheses(_compact(value))
    cast = _CAST.match(text)
    if cast is not None and matching_close(text, cast.end() - 1) == len(text) - 1:
        return _declared_word(cast.group("type"), text[cast.end() : -1])
    is_bytes = type_name.startswith("bytes")
    if _SELECTOR_MEMBER.fullmatch(text):
        return SelectorWord(ERC1271_SELECTOR, LEFT_ALIGNED_OFFSET) if is_bytes else None
    literal = _literal_value(text)
    if literal is None:
        return None
    if is_bytes:
        width = int(type_name[len("bytes") :])
        if not 1 <= width <= _WORD_BYTES or literal >= 1 << (width * 8):
            return None
        return _word_from_value(literal << ((_WORD_BYTES - width) * 8))
    return selector_word(text)


def _yul_expression(source: str, offset: int) -> str:
    """The Yul expression that starts at ``offset``: a literal, a name, or one call.

    ``""`` when there is none, or when it is longer than ``MAX_EXPRESSION_CHARS``.
    """
    token = _YUL_TOKEN.match(source, offset)
    if token is None:
        return ""
    end = token.end()
    after = _OPEN_PARENTHESIS.match(source, end)
    if after is not None:
        close = matching_close(source, after.end() - 1)
        if close is not None:
            end = close + 1
    if end - token.start(1) > MAX_EXPRESSION_CHARS:
        return ""
    return source[token.start(1) : end]


def _location(expression: str) -> _Location | None:
    """Split a pointer expression into a base and a constant number of bytes.

    A literal has the empty base. ``add`` with one literal argument moves the other
    argument's position by that amount. Any other expression is its own base. An
    expression longer than ``MAX_EXPRESSION_CHARS`` has no position.
    """
    if len(expression) > MAX_EXPRESSION_CHARS:
        return None
    text = _strip_parentheses(_compact(expression))
    if not text:
        return None
    value = _literal_value(text)
    if value is not None:
        return _Location("", value)
    arguments = _call_arguments(text, "add")
    if arguments is not None and len(arguments) == 2:
        for base, amount in (arguments, reversed(arguments)):
            delta = _literal_value(amount)
            if delta is not None:
                inner = _location(base)
                return None if inner is None else _Location(inner.base, inner.delta + delta)
    return _Location(text, 0)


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
