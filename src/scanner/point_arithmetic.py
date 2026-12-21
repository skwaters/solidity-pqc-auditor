"""Tell ``ecrecover`` used for arithmetic on a curve point from a key recovery.

``ecrecover(hash, v, r, s)`` returns the address of the point
``r⁻¹ · (s · R − hash · G)``, where ``R`` is the point whose x ordinate is ``r``
and ``G`` is the generator. A signature check passes a message hash and the
``r`` and ``s`` of a signature. Code that needs arithmetic on secp256k1 points,
and has no precompile for it, passes numbers it worked out instead and compares
the address returned with an address it expects. There are two uses, and
Chainlink's VRF has both.

With a zero hash the call multiplies a point (``MULTIPLIES``):

    bytes32 scalarTimesX = bytes32(mulmod(scalar, x, GROUP_ORDER));
    address actual = ecrecover(bytes32(0), v, bytes32(x), scalarTimesX);

This is ``scalar · P``, which anyone can work out. Nothing is proved by it, so
the question of which signers the line accepts does not apply.

With a hash that was worked out the call combines a point with the generator
(``COMBINES``):

    bytes32 pseudoHash = bytes32(GROUP_ORDER - mulmod(p[0], s, GROUP_ORDER));
    bytes32 pseudoSignature = bytes32(mulmod(c, p[0], GROUP_ORDER));
    address computed = ecrecover(pseudoHash, v, bytes32(p[0]), pseudoSignature);

This is ``c · P + s · G``. Comparing it with a given address is the equation a
Schnorr signature satisfies, and the one the holder of the private key of ``P``
proves in a VRF. Chainflip's ``KeyManager`` checks the signature of its key this
way. Only the holder of that key can produce numbers that pass, so the line is a
check that needs a key, though no signer is recovered by it.

Either way the line depends on secp256k1 and is still reported.

A call has four arguments. It multiplies when its hash is a literal zero, as in
``bytes32(0)``. Otherwise it combines when its hash, or its ``s``, is worked out
with ``mulmod``.

A value is worked out with ``mulmod`` when the argument holds a ``mulmod(...)``
call, or when it is a plain name, with or without ``bytes32(...)``, ``uint256(...)``
or ``uint(...)`` around it, that the function sets with ``mulmod`` above the call.

A name counts only when every write of it above the call, in the same function,
is ``name = expression;`` with a ``mulmod(...)`` call in the expression, and there
is at least one. A write of another form (``+=``, ``:=`` in assembly, a tuple on
the left of ``=``) says nothing about the value, so the name does not count. A
name that is only a parameter does not count either. So a value that may come
from a signature on any path keeps the line an ordinary key recovery.

The match is textual, in source order. It does not follow control flow, values
passed between functions, or a name that is declared again in an inner block.
What a combination is compared with is not read, so one that opens a commitment
and proves no key is taken for a key check all the same. An ``ecrecover`` reached
through assembly or through the precompile address is not looked at.

Functions here expect prepared source (comments stripped, strings masked).
Deterministic. Standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from scanner.brackets import argument_spans, matching_close, matching_open
from scanner.limits import MAX_EXPRESSION_CHARS

_ECRECOVER_WORD = re.compile(r"(?<![\w$])ecrecover(?![\w$])")
_ECRECOVER_CALL = re.compile(r"(?<![\w$.])ecrecover\s*(?P<open>\()")
_MULMOD_CALL = re.compile(r"(?<![\w$.])mulmod\s*\(")
_ECRECOVER_ARGUMENTS = 4
_HASH, _S = 0, 3

_CAST = re.compile(r"(?:bytes32|uint256|uint)\s*(?P<open>\()")
_ZERO = re.compile(r"0+|0[xX]0+")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
# A name and the operator that writes it. ``==`` and ``=>`` are not writes, and
# neither are ``<=``, ``>=`` and ``!=``, whose first character is not matched.
_WRITE = re.compile(
    r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*(?P<operator>:=|<<=|>>=|[-+*/%|&^]=|=(?![=>]))"
)
_TUPLE_WRITE = re.compile(r"\)\s*=(?![=>])")
_NEVER = -1

MULTIPLIES = "MULTIPLIES"
"""The call multiplies a point: its hash is a literal zero."""
COMBINES = "COMBINES"
"""The call combines a point with the generator: its hash or ``s`` is worked out."""


@dataclass(frozen=True)
class _Written:
    """Where one name is written in a function body.

    Attributes:
        first: Offset of its first write.
        first_unknown: Offset of its first write that is not ``name = expression;``
            with a ``mulmod`` call in the expression, or ``_NEVER``.
    """

    first: int
    first_unknown: int


class FunctionWrites:
    """The writes in one function body, read once and asked about by name.

    Reading costs one pass over the body, however many calls ask.
    """

    def __init__(self, source: str, body_start: int, body_end: int) -> None:
        self._written: dict[str, _Written] = {}
        # Where a tuple too long to read is written: any name may be among its names.
        self._unread_tuple = _NEVER
        for write in _WRITE.finditer(source, body_start, body_end):
            known = write.group("operator") == "=" and _sets_with_mulmod(
                source, write.end(), body_end
            )
            self._note(write.group("name"), write.start(), known)
        for close in _TUPLE_WRITE.finditer(source, body_start, body_end):
            open_index = matching_open(source, close.start())
            if open_index is None or open_index < body_start:
                continue
            if close.start() - open_index > MAX_EXPRESSION_CHARS:
                if self._unread_tuple == _NEVER:
                    self._unread_tuple = open_index
                continue
            for name in _NAME.finditer(source, open_index, close.start()):
                self._note(name.group(), name.start(), False)

    def _note(self, name: str, offset: int, known: bool) -> None:
        written = self._written.get(name)
        first = offset if written is None else min(written.first, offset)
        unknown = _NEVER if written is None else written.first_unknown
        if not known and (unknown == _NEVER or offset < unknown):
            unknown = offset
        self._written[name] = _Written(first, unknown)

    def set_with_mulmod_before(self, name: str, offset: int) -> bool:
        """Whether ``name`` is written above ``offset``, and only with ``mulmod``."""
        written = self._written.get(name)
        if written is None or written.first >= offset:
            return False
        if self._unread_tuple != _NEVER and self._unread_tuple < offset:
            return False
        return written.first_unknown == _NEVER or written.first_unknown >= offset


def _sets_with_mulmod(source: str, start: int, body_end: int) -> bool:
    """Whether the expression from ``start`` to its ``;`` holds a ``mulmod`` call.

    ``False`` when no ``;`` follows within ``MAX_EXPRESSION_CHARS`` or the body.
    """
    limit = min(body_end, start + MAX_EXPRESSION_CHARS)
    end = source.find(";", start, limit)
    return end != -1 and _MULMOD_CALL.search(source, start, end) is not None


def point_arithmetic(
    source: str, line_start: int, line_end: int, writes: FunctionWrites | None
) -> str | None:
    """Which arithmetic on a point the ``ecrecover`` on a line does, if it does any.

    Args:
        source: The prepared source.
        line_start: Offset at which the line starts.
        line_end: Offset at which it ends.
        writes: The writes of the function the line is in, or ``None`` when the
            line is in no function. A name is then never followed.

    Returns:
        ``None`` unless the line holds at least one ``ecrecover(...)`` call, every
        ``ecrecover`` on it is such a call, and each of them does arithmetic as
        the module documentation defines it. Then ``COMBINES`` when one of them
        combines a point with the generator, and ``MULTIPLIES`` when every one
        only multiplies.
    """
    calls = list(_ECRECOVER_CALL.finditer(source, line_start, line_end))
    if not calls or len(calls) != len(_ECRECOVER_WORD.findall(source, line_start, line_end)):
        return None
    found = [_arithmetic(source, call, writes) for call in calls]
    if None in found:
        return None
    return COMBINES if COMBINES in found else MULTIPLIES


def _arithmetic(source: str, call: re.Match[str], writes: FunctionWrites | None) -> str | None:
    """Which arithmetic one call does, or ``None`` for a call that does none."""
    spans = argument_spans(source, call.start("open"))
    if spans is None or len(spans) != _ECRECOVER_ARGUMENTS:
        return None
    digest = _argument(source, *spans[_HASH])
    s_value = _argument(source, *spans[_S])
    if digest is not None and _ZERO.fullmatch(_without_casts(digest)) is not None:
        return MULTIPLIES
    if any(
        value is not None and _worked_out(value, call.start(), writes)
        for value in (digest, s_value)
    ):
        return COMBINES
    return None


def _argument(source: str, start: int, end: int) -> str | None:
    """An argument without the space around it. ``None`` when it is too long to read."""
    text = source[start:end].strip()
    return text if len(text) <= MAX_EXPRESSION_CHARS else None


def _without_casts(text: str) -> str:
    """``text`` without the ``bytes32(...)``, ``uint256(...)`` and ``uint(...)`` around it."""
    while True:
        cast = _CAST.match(text)
        if cast is None or matching_close(text, cast.start("open")) != len(text) - 1:
            return text
        text = text[cast.end("open") : -1].strip()


def _worked_out(value: str, call_start: int, writes: FunctionWrites | None) -> bool:
    """Whether an argument holds a ``mulmod`` call or is a name set with one."""
    if _MULMOD_CALL.search(value) is not None:
        return True
    name = _without_casts(value)
    if writes is None or _NAME.fullmatch(name) is None:
        return False
    return writes.set_with_mulmod_before(name, call_start)


__all__ = ["COMBINES", "MULTIPLIES", "FunctionWrites", "point_arithmetic"]
