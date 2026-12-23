"""Whether the signature a contract signer is handed can only have one length.

ERC-1271 takes the signature as ``bytes`` of any length, which is what lets a
signer contract verify another scheme. Code that asks a contract signer can
still take that away, by building the signature from the three values of a
secp256k1 signature before it asks::

    SignatureChecker.isValidSignatureNow(signer, hash, abi.encodePacked(r, s, v))

The signer contract is then handed exactly 65 bytes. This module reads, for one
ERC-1271 check or one call to a signature checker library, whether the code
fixes the length in one of three ways:

``PACKED``
    The signature the call is given is ``abi.encodePacked`` or ``bytes.concat``
    of ``r``, ``s`` and ``v`` (65 bytes) or of ``r`` and ``vs`` (64 bytes). It is
    written in the call, or in the one declaration of a local ``bytes memory``
    name the call is given.

``VALUES``
    A signature checker call ends with ``v, r, s`` or with ``r, vs`` where a
    signature would be, as two overloads of Solady's ``SignatureCheckerLib`` do.

``REQUIRED``
    The call is given a name the function never writes to, and a statement at
    the top level of the function, before the call, lets nothing but one length
    through: ``require(name.length == 65, ...)``, or ``if (name.length != 65)``
    followed by ``revert`` or ``return``.

What this cannot see: values under other names than ``r``, ``s``, ``v`` and
``vs`` (an underscore before or after the name is allowed, and so is one cast),
a length required inside a branch, in a modifier or in another function, a
signature written to in assembly, and an ERC-1271 call made with ``staticcall``.
Each of them leaves the answer as it was.

Functions here expect prepared source (comments stripped, strings masked).
Deterministic. Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from scanner.brackets import BracketMap, bracket_map
from scanner.functions import IDENTIFIER
from scanner.limits import MAX_CALL_SPAN, MAX_EXPRESSION_CHARS

PACKED = "PACKED"
VALUES = "VALUES"
REQUIRED = "REQUIRED"
HOW_VALUES: tuple[str, ...] = (PACKED, VALUES, REQUIRED)

# The lengths that are read: v, r and s, and the compact form of EIP-2098.
FULL_LENGTH = 65
COMPACT_LENGTH = 64
FIXED_LENGTHS: tuple[int, ...] = (COMPACT_LENGTH, FULL_LENGTH)

# The names of the values, by the length they make together.
_NAMES_BY_LENGTH: dict[tuple[str, ...], int] = {
    ("r", "s", "v"): FULL_LENGTH,
    ("r", "vs"): COMPACT_LENGTH,
}
# The same names in the order a checker overload takes them.
_VALUE_ORDERS: tuple[tuple[tuple[str, ...], int], ...] = (
    (("v", "r", "s"), FULL_LENGTH),
    (("r", "vs"), COMPACT_LENGTH),
)

# Scanning allowed for one source: a multiple of its length, and a fixed part
# that covers every real file. A source written to be slow has many checks in
# one long function, and each of them reads that function.
SCAN_FACTOR = 8
SCAN_FIXED = 1_000_000
# How many times a function's body is read for one check, at most.
_BODY_READS = 6

_PATH = rf"{IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*"
_ASK = re.compile(r"(?<![\w$])isValidSignature\s*\(")
_CHECKER = re.compile(r"(?<![\w$])(?:is|are)Valid\w*?Signatures?Now\w*\s*\(")
_PACK = re.compile(r"\s*(?:abi\s*\.\s*encodePacked|bytes\s*\.\s*concat)\s*\(")
# One value: a name or a path, with at most one cast around it.
_VALUE = re.compile(
    rf"\s*(?:{IDENTIFIER}\s*\(\s*(?P<cast>{_PATH})\s*\)|(?P<path>{_PATH}))\s*",
)
_NAME_ONLY = re.compile(rf"\s*(?P<name>{IDENTIFIER})\s*")
_PATH_ONLY = re.compile(rf"\s*(?P<path>{_PATH})\s*")
_SPACE = re.compile(r"\s*")
_CURLY = re.compile(r"\{")
_TUPLE_WRITE = re.compile(r"\((?P<items>[^()=;{}]*)\)\s*=(?!=)")
_WORD = re.compile(rf"{IDENTIFIER}")


@dataclass(frozen=True)
class FixedSignature:
    """A signature length the code fixes before it asks a contract signer.

    Attributes:
        length: One of ``FIXED_LENGTHS``.
        how: One of ``HOW_VALUES``.
    """

    length: int
    how: str


class SignatureReader:
    """Reads the checks of one prepared source, inside one budget of scanning.

    Args:
        source: The prepared source.
        body_at: For the span of a line, the ``(body_start, body_end)`` of the
            one function it is in, or ``None``. It is asked only for a check
            that is given a plain name.
    """

    def __init__(self, source: str, body_at: Callable[[int, int], tuple[int, int] | None]) -> None:
        self._source = source
        self._body_at = body_at
        self._budget = SCAN_FACTOR * len(source) + SCAN_FIXED

    def fixed(self, line_start: int, line_end: int) -> FixedSignature | None:
        """The fixed length of the signature the check on one line hands on, or ``None``.

        ``None`` too when the line has no call that is read or more than one,
        when its brackets never close, and when the budget is used up.
        """
        source = self._source
        if not self._spend(line_end - line_start):
            return None
        calls = [
            (found, checker)
            for pattern, checker in ((_ASK, False), (_CHECKER, True))
            for found in pattern.finditer(source, line_start, line_end)
        ]
        if len(calls) != 1:
            return None
        call, checker = calls[0]
        brackets = bracket_map(source)
        spans = _spans(brackets, call.end() - 1)
        if spans is None or len(spans) < 2:
            return None
        if checker:
            length = _trailing_values(source, spans)
            if length is not None:
                return FixedSignature(length, VALUES)
        elif len(spans) != 2:
            return None
        start, end = spans[-1]
        length = _packed_length(source, brackets, start, end)
        if length is not None:
            return FixedSignature(length, PACKED)
        if end - start > MAX_EXPRESSION_CHARS:
            return None
        path = _PATH_ONLY.fullmatch(source, start, end)
        if path is None:
            return None
        body = self._body_at(line_start, line_end)
        if body is None or not self._spend(_BODY_READS * (body[1] - body[0])):
            return None
        name = "".join(path.group("path").split())
        length = _declared_packed(source, brackets, body, name, call.start())
        if length is not None:
            return FixedSignature(length, PACKED)
        length = _required_length(source, brackets, body, name, call.start())
        return FixedSignature(length, REQUIRED) if length is not None else None

    def _spend(self, cost: int) -> bool:
        """Take ``cost`` characters of scanning from the budget; ``False`` when it is used up."""
        if cost > self._budget:
            self._budget = 0
            return False
        self._budget -= cost
        return True


def _spans(brackets: BracketMap, open_index: int) -> list[tuple[int, int]] | None:
    """The arguments of the call opened at ``open_index``, or ``None`` when they are not read."""
    close_index = brackets.close_of(open_index)
    if close_index is None or close_index - open_index > MAX_CALL_SPAN:
        return None
    return brackets.argument_spans(open_index)


def _value_name(source: str, start: int, end: int) -> str | None:
    """The name one value goes by: its last part, in lower case, without outer underscores."""
    if end - start > MAX_EXPRESSION_CHARS:
        return None
    found = _VALUE.fullmatch(source, start, end)
    if found is None:
        return None
    path = found.group("cast") or found.group("path")
    last = path.rsplit(".", 1)[-1].strip().strip("_").lower()
    return last or None


def _names(source: str, spans: list[tuple[int, int]]) -> tuple[str, ...] | None:
    names: list[str] = []
    for start, end in spans:
        name = _value_name(source, start, end)
        if name is None:
            return None
        names.append(name)
    return tuple(names)


def _trailing_values(source: str, spans: list[tuple[int, int]]) -> int | None:
    """The length a checker call fixes by ending with ``v, r, s`` or with ``r, vs``.

    At least one argument has to come before them: the hash, and the signer
    when the call is not written on it.
    """
    for order, length in _VALUE_ORDERS:
        if len(spans) > len(order) and _names(source, spans[-len(order) :]) == order:
            return length
    return None


def _packed_length(source: str, brackets: BracketMap, start: int, end: int) -> int | None:
    """The length of the expression from ``start`` to ``end`` when it packs the values."""
    pack = _PACK.match(source, start, end)
    if pack is None:
        return None
    close_index = brackets.close_of(pack.end() - 1)
    if close_index is None or _after_space(source, close_index + 1, end) != end:
        return None
    spans = _spans(brackets, pack.end() - 1)
    if spans is None:
        return None
    names = _names(source, spans)
    return _NAMES_BY_LENGTH.get(tuple(sorted(names))) if names is not None else None


def _after_space(source: str, start: int, end: int) -> int:
    space = _SPACE.match(source, start, end)
    return space.end() if space else start


def _writes(source: str, body: tuple[int, int], name: str) -> list[re.Match[str]] | None:
    """Each place the function assigns to ``name``, or ``None`` when a tuple writes to it."""
    for tuple_write in _TUPLE_WRITE.finditer(source, *body):
        for item in tuple_write.group("items").split(","):
            words = _WORD.findall(item)
            if words and words[-1] == name:
                return None
    assigned = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*(?::=|=(?!=))")
    return list(assigned.finditer(source, *body))


def _declared_packed(
    source: str, brackets: BracketMap, body: tuple[int, int], name: str, before: int
) -> int | None:
    """The length ``name`` is declared with, when that is the only write to it.

    The declaration is ``bytes memory name = <the values, packed>;`` and comes
    before offset ``before``, where the call is.
    """
    writes = _writes(source, body, name)
    if writes is None or len(writes) != 1:
        return None
    declared = re.compile(rf"(?<![\w$.])bytes\s+memory\s+{re.escape(name)}\s*=(?!=)")
    found = declared.search(source, *body)
    if found is None:
        return None
    end = source.find(";", found.end(), before)
    return _packed_length(source, brackets, found.end(), end) if end != -1 else None


def _required_length(
    source: str, brackets: BracketMap, body: tuple[int, int], name: str, before: int
) -> int | None:
    """The one length a top-level statement before offset ``before`` requires of ``name``.

    ``None`` when the function writes to ``name``, since the length required
    may then be that of another value.
    """
    base = name.split(".", 1)[0]
    if _writes(source, body, base) != []:
        return None
    path = r"\s*\.\s*".join(re.escape(part) for part in name.split("."))
    lengths = "|".join(str(length) for length in FIXED_LENGTHS)
    required = re.compile(
        rf"(?<![\w$.])(?:require\s*\(\s*{path}\s*\.\s*length\s*==\s*(?P<held>{lengths})\s*(?:[,)]|&&)"
        rf"|if\s*\(\s*{path}\s*\.\s*length\s*!=\s*(?P<left>{lengths})\s*\)\s*\{{?\s*"
        rf"(?:revert|return)(?![\w$]))"
    )
    for found in required.finditer(source, body[0], before):
        if _at_top_level(source, brackets, body[0], found.start()):
            return int(found.group("held") or found.group("left"))
    return None


def _at_top_level(source: str, brackets: BracketMap, body_start: int, at: int) -> bool:
    """Whether offset ``at`` is in the body opened at ``body_start`` and in no block inside it."""
    position = body_start + 1
    while True:
        opened = _CURLY.search(source, position, at)
        if opened is None:
            return True
        close_index = brackets.close_of(opened.start())
        if close_index is None or close_index > at:
            return False
        position = close_index + 1


__all__ = [
    "COMPACT_LENGTH",
    "FIXED_LENGTHS",
    "FULL_LENGTH",
    "HOW_VALUES",
    "PACKED",
    "REQUIRED",
    "SCAN_FACTOR",
    "SCAN_FIXED",
    "VALUES",
    "FixedSignature",
    "SignatureReader",
]
