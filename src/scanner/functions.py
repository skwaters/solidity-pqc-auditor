"""The functions of a prepared Solidity source: what each one is and where its body lies.

This is not a parser. It finds each ``function``, ``modifier``, ``constructor``,
``fallback`` and ``receive`` head, walks its header to the opening brace of the
body, and takes the matching closing brace as the end. That is enough to say
which function a line belongs to and which functions a contract exposes.

A head inside the body of a function already found is skipped. A Yul function
in an assembly block and a function type in a declaration are therefore part of
the Solidity function around them, and a declaration without a body, as in an
interface, is not listed.

Each stretch of source is walked once, so the cost is linear in the size of the
source. Functions here expect prepared source (comments stripped, strings
masked). Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

from scanner.brackets import BracketMap, bracket_map
from scanner.limits import MAX_FUNCTION_HEADER_CHARS

FUNCTION = "function"
MODIFIER = "modifier"
CONSTRUCTOR = "constructor"
FALLBACK = "fallback"
RECEIVE = "receive"

CONTRACT = "contract"
LIBRARY = "library"
INTERFACE = "interface"
FILE_LEVEL = ""

IDENTIFIER = r"[A-Za-z_$][A-Za-z0-9_$]*"

_FUNCTION_HEAD = re.compile(
    rf"(?<![\w$])(?:(?P<named>function|modifier)(?![\w$])(?:\s+(?P<name>{IDENTIFIER}))?"
    r"|(?P<special>constructor|fallback|receive)(?![\w$]))"
)
_CONTAINER_HEAD = re.compile(
    rf"(?<![\w$])(?P<kind>contract|library|interface)\s+(?P<name>{IDENTIFIER})(?![\w$])"
)
_INHERITS = re.compile(r"\s*is(?![\w$])")
_BASE_NAME = re.compile(rf"\s*(?:{IDENTIFIER}\s*\.\s*)*(?P<name>{IDENTIFIER})\s*")
# The type at the start of a parameter: a name, which may be qualified, and any array suffixes.
_PARAMETER_TYPE = re.compile(rf"\s*({IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*(?:\s*\[[^\]]*\])*)")
_HEAD_KEYWORD = r"(?<![\w$])(?:function|modifier|constructor|fallback|receive)(?![\w$])"
# What ends a stretch of header: a bracket, a semicolon, or the head of another function.
_HEADER_STOP = re.compile(rf"[()\[\]{{}};]|{_HEAD_KEYWORD}")
_VISIBILITY = re.compile(r"(?<![\w$])(external|public|internal|private)(?![\w$])")
_SPACE = re.compile(r"\s*")


@dataclass(frozen=True)
class FunctionScope:
    """One function, modifier or special function that has a body.

    Attributes:
        name: The name as written, or ``""`` for a constructor, ``fallback``,
            ``receive`` and the unnamed fallback function of old Solidity.
        kind: ``FUNCTION``, ``MODIFIER``, ``CONSTRUCTOR``, ``FALLBACK`` or ``RECEIVE``.
        container: ``CONTRACT``, ``LIBRARY`` or ``INTERFACE``, or ``FILE_LEVEL``
            for a function outside all of them.
        visibility: The visibility keyword in the header, or ``""`` for none.
        container_name: The name of the contract, library or interface the
            function is in, or ``""`` at file level.
        parameter_types: The type each parameter starts with, without spaces,
            as written: a data location and a parameter name are left out.
        start: Offset of the keyword that opens the head.
        header_start: Offset just after the parameter list, or after the name of
            a modifier without one.
        body_start: Offset of the brace that opens the body.
        body_end: Offset of the brace that closes it.
    """

    name: str
    kind: str
    container: str
    visibility: str
    container_name: str
    parameter_types: tuple[str, ...]
    start: int
    header_start: int
    body_start: int
    body_end: int

    @property
    def is_exposed(self) -> bool:
        """Whether this is callable from outside when its container is deployed.

        True for an external or public function, a fallback or receive function
        and a constructor, in a contract or a library. A function written
        without a visibility keyword is public, as it was before Solidity 0.5.
        """
        if self.kind == MODIFIER or self.container in (INTERFACE, FILE_LEVEL):
            return False
        if self.kind != FUNCTION:
            return True
        return self.visibility in ("external", "public", "")

    @property
    def is_entry(self) -> bool:
        """Whether an account or another contract can call this directly.

        True for the external and public functions of a contract, its fallback
        and receive functions and its constructor. A function of a contract
        written without a visibility keyword is public, as it was before
        Solidity 0.5. A function of a library is never an entry: a library is
        reached through the contract that uses it.
        """
        return self.container == CONTRACT and self.is_exposed


@dataclass(frozen=True)
class ContainerScope:
    """One contract, library or interface.

    Attributes:
        name: Its name.
        kind: ``CONTRACT``, ``LIBRARY`` or ``INTERFACE``.
        bases: The names after ``is``, in the order written. A qualified name
            such as ``Lib.Base`` is given by its last part.
        start: Offset of the keyword that opens the head.
        end: Offset of the brace that closes the body.
    """

    name: str
    kind: str
    bases: tuple[str, ...]
    start: int
    end: int


def find_functions(source: str) -> list[FunctionScope]:
    """Every function with a body in prepared ``source``, in source order.

    The functions do not overlap. A head whose brackets never close, or whose
    header runs for more than ``MAX_FUNCTION_HEADER_CHARS`` without reaching a
    body, is left out.
    """
    brackets = bracket_map(source)
    containers = find_containers(source)
    container_starts = [container.start for container in containers]
    found: list[FunctionScope] = []
    consumed_until = 0
    for head in _FUNCTION_HEAD.finditer(source):
        if head.start() < consumed_until:
            continue
        kind = head.group("special") or head.group("named")
        header_start = _after_parameters(source, brackets, head.end(), optional=kind == MODIFIER)
        if header_start is None:
            consumed_until = head.end()
            continue
        body_start, walked_to = _find_body(source, brackets, header_start)
        consumed_until = walked_to
        if body_start is None:
            continue
        body_end = brackets.close_of(body_start)
        if body_end is None:
            continue
        consumed_until = body_end + 1
        visibility = _VISIBILITY.search(source, header_start, body_start)
        container = _container_of(head.start(), containers, container_starts)
        found.append(
            FunctionScope(
                name=head.group("name") or "",
                kind=kind,
                container=container.kind if container else FILE_LEVEL,
                visibility=visibility.group(1) if visibility and kind != MODIFIER else "",
                container_name=container.name if container else "",
                parameter_types=_parameter_types(source, brackets, head.end()),
                start=head.start(),
                header_start=header_start,
                body_start=body_start,
                body_end=body_end,
            )
        )
    return found


def _after_parameters(
    source: str, brackets: BracketMap, position: int, *, optional: bool
) -> int | None:
    """Offset just after the parameter list that starts at or after ``position``.

    ``position`` itself when there is no list and ``optional`` allows that, as
    for ``modifier onlyOwner {``. ``None`` when a list is required and missing,
    or never closes.
    """
    space = _SPACE.match(source, position)
    open_index = space.end() if space else position
    if open_index >= len(source) or source[open_index] != "(":
        return position if optional else None
    close_index = brackets.close_of(open_index)
    return None if close_index is None else close_index + 1


def _find_body(source: str, brackets: BracketMap, header_start: int) -> tuple[int | None, int]:
    """Walk a header from ``header_start`` to the brace that opens the body.

    Bracketed groups, such as the arguments of a modifier and a ``returns``
    list, are stepped over. Returns the offset of the brace, or ``None`` when
    the header ends another way, together with the offset the walk reached. A
    header that runs into the head of another function ends there.
    """
    limit = min(len(source), header_start + MAX_FUNCTION_HEADER_CHARS)
    position = header_start
    while position < limit:
        stop = _HEADER_STOP.search(source, position, limit)
        if stop is None:
            return None, limit
        character = stop.group()
        if len(character) > 1:
            # A header never holds another head outside brackets: this one was cut short.
            return None, stop.start()
        if character == "{":
            return stop.start(), stop.start() + 1
        if character not in "([":
            return None, stop.start() + 1
        close_index = brackets.close_of(stop.start())
        if close_index is None:
            return None, stop.start() + 1
        position = close_index + 1
    return None, max(position, header_start)


def _parameter_types(source: str, brackets: BracketMap, position: int) -> tuple[str, ...]:
    """The type each parameter of the list at or after ``position`` starts with."""
    space = _SPACE.match(source, position)
    open_index = space.end() if space else position
    if open_index >= len(source) or source[open_index] != "(":
        return ()
    spans = brackets.argument_spans(open_index)
    types: list[str] = []
    for start, end in spans or ():
        found = _PARAMETER_TYPE.match(source, start, end)
        if found is not None:
            types.append("".join(found.group(1).split()))
        elif source[start:end].strip():
            types.append("?")
    return tuple(types)


def find_containers(source: str) -> list[ContainerScope]:
    """Each contract, library and interface of prepared ``source``, in source order."""
    brackets = bracket_map(source)
    found: list[ContainerScope] = []
    consumed_until = 0
    for head in _CONTAINER_HEAD.finditer(source):
        if head.start() < consumed_until:
            continue
        body_start, walked_to = _find_body(source, brackets, head.end())
        consumed_until = walked_to
        if body_start is None:
            continue
        body_end = brackets.close_of(body_start)
        if body_end is None:
            continue
        consumed_until = body_end + 1
        found.append(
            ContainerScope(
                name=head.group("name"),
                kind=head.group("kind"),
                bases=_base_names(source, brackets, head.end(), body_start),
                start=head.start(),
                end=body_end,
            )
        )
    return found


def _base_names(source: str, brackets: BracketMap, start: int, end: int) -> tuple[str, ...]:
    """The names a container inherits from, read from its header."""
    inherits = _INHERITS.match(source, start, end)
    if inherits is None:
        return ()
    names: list[str] = []
    position = inherits.end()
    while position < end:
        base = _BASE_NAME.match(source, position, end)
        if base is None:
            break
        names.append(base.group("name"))
        position = base.end()
        if position < end and source[position] == "(":
            close_index = brackets.close_of(position)
            if close_index is None or close_index >= end:
                break
            space = _SPACE.match(source, close_index + 1, end)
            position = space.end() if space else close_index + 1
        if position >= end or source[position] != ",":
            break
        position += 1
    return tuple(names)


def _container_of(
    offset: int, containers: list[ContainerScope], starts: list[int]
) -> ContainerScope | None:
    """The container that holds ``offset``, or ``None`` at file level."""
    index = bisect_right(starts, offset) - 1
    if index < 0:
        return None
    return containers[index] if offset <= containers[index].end else None


def function_index_at_line(
    functions: list[FunctionScope], starts: list[int], line_start: int, line_end: int
) -> int | None:
    """Index of the one function that the line from ``line_start`` to ``line_end`` is in.

    ``starts`` is the ``start`` of each of ``functions``, which are in source
    order. ``None`` when no function reaches the line, or when two do, as in
    source written on a single line.
    """
    index = bisect_right(starts, max(line_start, line_end - 1)) - 1
    if index < 0 or functions[index].body_end < line_start:
        return None
    if index > 0 and functions[index - 1].body_end >= line_start:
        return None
    return index
