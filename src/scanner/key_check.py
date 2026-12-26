"""What a key recovery would need before its check could accept a contract signer.

A check that recovers a secp256k1 key accepts key holders only, so its code has
to change before a signer can move to another scheme. Two things in the source
decide what that change is, and this module reads both for one key recovery.

**Whether the code names the signer it expects** (``KeyCheck.signer``).

``NAMED``
    The recovered address is required to equal one plain name::

        require(ECDSA.recover(digest, signature) == validator);

        address signer = ECDSA.recover(hash, v, r, s);
        if (signer != owner) revert InvalidSigner();

    The code holds an address before it checks, so that address could be asked
    through ERC-1271.

``FROM_SIGNATURE``
    The recovered address is used to look something up, and is required to
    equal no name::

        address signer = ecrecover(h, v, rs[i], ss[i]);
        o = s_oracles[signer];

    The signature is the only thing that says who signed. There is no address
    to ask until a call names one.

**How the signature reaches the function** (``KeyCheck.form``), read only for a
function that an account or another contract can call directly.

``BYTES``
    The recovery is given one ``bytes`` parameter of the function, which can be
    of any length.

``FIXED_VALUES``
    The recovery is given two ``bytes32`` parameters of the function, or
    elements of ``bytes32[]`` parameters, as ``r`` and ``s``. A call to the
    function cannot carry a longer signature.

**What a call that asks the named signer would be given**, read only where the
signer is ``NAMED`` and the form is ``BYTES``. Such a check can ask the signer
with what the function already has, and the call needs the hash the recovery is
given and nothing left over from the recovery:

``KeyCheck.hash_name``
    The hash, when it is written as one plain name: ``digest`` in
    ``ECDSA.recover(digest, signature)`` and in ``digest.recover(signature)``.
    Anything longer is not given back: prepared source has its strings masked,
    so a longer expression cannot be quoted as it was written.

``KeyCheck.only_compared``
    Whether the recovered address is used for nothing but its comparison with
    the named signer and with ``address(0)``. A recovery written inside its
    comparison is. One kept in a local is when the local is declared in the
    function as an ``address``, on its own and not in a tuple, and every later
    use of it is such a comparison.
    Where it is not, a call that replaces the recovery would leave a use
    without a value.

``KeyCheck.pure``
    Whether the function is declared ``pure``. A call that asks a contract
    reads state, so such a function would have to become ``view``.

Everything else is ``NOT_READ``, and a wrong answer is worse here than none, so
the reader gives up early. It does not read:

* a comparison with anything but a plain name or ``address(0)``, such as an
  element of a list (``signer != validators[i]``);
* a comparison whose statement it cannot place. ``==`` counts as a requirement
  in ``require``, ``assert`` and ``return``. ``!=`` counts in an ``if`` that is
  followed by ``revert`` or ``return``. The other way round is a refusal, as a
  duplicate check is, and names no expected signer. Anything else, such as a
  comparison kept in a ``bool``, is not read;
* a recovered address that is required to equal a name and is also used to
  look something up, or one compared with two names;
* a recovered address that is passed to another function or returned;
* a recovery whose result is not kept in one local that is given a value once;
* a call that is not ``ecrecover`` or a ``recover`` or ``tryRecover`` of an
  ECDSA library, when reading the signature's form;
* a signature that reaches the recovery as anything but the function's own
  parameters, such as a field of a struct or a local split from ``bytes``.

Functions here expect prepared source (comments stripped, strings masked).
Deterministic. Standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from scanner.brackets import BracketMap, bracket_map
from scanner.functions import IDENTIFIER, FunctionScope
from scanner.limits import MAX_CALL_SPAN, MAX_EXPRESSION_CHARS

NAMED = "NAMED"
FROM_SIGNATURE = "FROM_SIGNATURE"
BYTES = "BYTES"
FIXED_VALUES = "FIXED_VALUES"
NOT_READ = "NOT_READ"
SIGNER_VALUES: tuple[str, ...] = (NAMED, FROM_SIGNATURE, NOT_READ)
FORM_VALUES: tuple[str, ...] = (BYTES, FIXED_VALUES, NOT_READ)

# Scanning allowed for one source: a multiple of its length, and a fixed part
# that covers every real file. A source written to be slow has many recoveries
# in one long function, and each of them reads that function.
SCAN_FACTOR = 8
SCAN_FIXED = 1_000_000
# How many times a function's body is read for one recovery, at most.
_BODY_READS = 3
# How far before a value its comparison, assignment or index is looked for.
_LOOK_BACK_CHARS = 256
# How far before a comparison the start of its statement is looked for.
_STATEMENT_CHARS = 1024
# What one look around a use of a name is charged to the budget.
_LOOK_COST = 2 * _LOOK_BACK_CHARS + _STATEMENT_CHARS
# How many members a receiver is followed back through, as in ``a.b(c).recover(``.
_MAX_CHAIN_LINKS = 8

# A key recovery, with the name it is called by.
_RECOVERY = re.compile(r"(?<![\w$])(?P<name>ecrecover|(?:try)?[rR]ecover\w*)\s*\(")
# The calls whose arguments are known: the builtin and the ECDSA libraries.
_KNOWN_CALLS = frozenset(
    {"ecrecover", "recover", "tryRecover", "recoverCalldata", "tryRecoverCalldata"}
)
# How many arguments a known call has when it is given the signature as bytes
# (one when it is written on the hash), and when it is given its values.
_BYTES_COUNTS = (1, 2)
_VALUE_COUNTS = (3, 4)

_PATH = rf"{IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*"
_NAME_ONLY = re.compile(rf"\s*(?P<name>{IDENTIFIER})\s*")
# A hash written as one plain name, or as a member of one: ``digest``, ``req.hash``.
_PATH_ONLY = re.compile(rf"\s*(?P<path>{_PATH})\s*")
# ``pure`` among the words between a function's parameters and its body.
_PURE = re.compile(r"(?<![\w$])pure(?![\w$])")
# One value handed to a recovery: a name, or one element of a name.
_VALUE = re.compile(rf"\s*(?P<name>{IDENTIFIER})\s*(?P<index>\[[^\[\]]*\])?\s*")
# One parameter: its type, then its data location and its name.
_PARAMETER = re.compile(
    rf"\s*(?P<type>{IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*(?:\s*\[[^\]]*\])*)"
    rf"(?P<words>(?:\s+{IDENTIFIER})*)\s*"
)
_NOT_A_NAME = frozenset({"memory", "calldata", "storage", "payable"})
_ARRAY_OF_VALUES = re.compile(r"bytes32\[[^\[\]]*\]")

_SPACE = re.compile(r"\s*")
# ``== `` or ``!= `` after a value, and what stands on its other side.
_OPERATOR_AFTER = re.compile(r"\s*(?P<operator>[!=]=)(?!=)\s*")
_ZERO_AFTER = re.compile(r"address\s*\(\s*0(?:x0+)?\s*\)")
_NAME_AFTER = re.compile(rf"(?P<path>{_PATH})(?![\w$])(?!\s*[.(\[])")
# The patterns below are matched on text read backwards, so each is written back to front.
_BACK_NAME = r"[A-Za-z0-9_$]*[A-Za-z_$]"
_BACK_PATH = rf"{_BACK_NAME}(?:\s*\.\s*{_BACK_NAME})*"
_OPERATOR_BEFORE = re.compile(r"\s*=(?P<operator>[!=])(?![=!<>])\s*")
_ZERO_BEFORE = re.compile(r"\)\s*(?:0+x)?0\s*\(\s*sserdda(?![\w$])")
_NAME_BEFORE = re.compile(rf"(?P<path>{_BACK_PATH})(?![\w$])(?!\s*[.\])])")
_ASSIGNED_BEFORE = re.compile(rf"\s*=\s*(?P<name>{_BACK_NAME})(?![\w$])(?!\s*\.)")
# ``address `` or ``address payable `` before the name of a local: its declaration.
_ADDRESS_BEFORE = re.compile(r"\s+(?:elbayap\s+)?sserdda(?![\w$.])")
# ``table[`` before a value, or ``][`` where the value is a second index.
_TABLE_BEFORE = re.compile(rf"\s*\[\s*(?:(?P<path>{_BACK_PATH})|\])")
_TABLE_AFTER = re.compile(r"\s*\]")
# ``(address name, ...) =`` before a value. Matched forwards, on a short text.
_TUPLE_BEFORE = re.compile(
    rf"\(\s*(?:address\s+(?:payable\s+)?)?(?P<name>{IDENTIFIER})\s*,[^()=;{{}}]*\)\s*=\s*\Z"
)
_STATEMENT_END = re.compile(r"\s*;")
# The first word of a statement, after an ``else``.
_HEAD = re.compile(rf"\s*(?:else(?![\w$])\s*)?(?P<word>{IDENTIFIER})?\s*")
# What follows the condition of an ``if`` that lets nothing else through.
_BAILS = re.compile(r"\s*\{?\s*(?:revert|return)(?![\w$])")
# The statements in which ``==`` is a requirement.
_REQUIRING = frozenset({"require", "assert", "return"})

# What a comparison has on its other side.
_ZERO = "ZERO"
_NAME = "NAME"
_OTHER = "OTHER"


@dataclass(frozen=True)
class KeyCheck:
    """What was read about one key recovery.

    Attributes:
        signer: One of ``SIGNER_VALUES``.
        signer_name: For ``NAMED``, the name the recovered address must equal.
            For ``FROM_SIGNATURE``, the name it is looked up in, or ``""`` when
            that is not a plain name.
        form: One of ``FORM_VALUES``.
        carried_by: The parameters that hold the signature, when a form was read.
        hash_name: For ``NAMED`` and ``BYTES``, the hash the recovery is given
            when it is written as one plain name. ``""`` otherwise.
        only_compared: For ``NAMED`` and ``BYTES``, whether the recovered address
            is used for nothing but comparisons with the named signer and with
            ``address(0)``. ``False`` otherwise.
        pure: For ``NAMED`` and ``BYTES``, whether the function is declared
            ``pure``. ``False`` otherwise.
    """

    signer: str = NOT_READ
    signer_name: str = ""
    form: str = NOT_READ
    carried_by: tuple[str, ...] = ()
    hash_name: str = ""
    only_compared: bool = False
    pure: bool = False

    @property
    def read(self) -> bool:
        """Whether either of the two was read."""
        return self.signer != NOT_READ or self.form != NOT_READ


_UNREAD = KeyCheck()


@dataclass(frozen=True)
class _Compared:
    """A comparison written on one value.

    Attributes:
        other: ``_ZERO``, ``_NAME`` or ``_OTHER``.
        name: The name, for ``_NAME``.
        equal: Whether the operator is ``==``.
        at: The offset of the operator.
    """

    other: str
    name: str
    equal: bool
    at: int


class KeyCheckReader:
    """Reads the key recoveries of one prepared source, inside one budget of scanning."""

    def __init__(self, source: str) -> None:
        self._source = source
        self._budget = SCAN_FACTOR * len(source) + SCAN_FIXED
        self._parameters: dict[int, dict[str, str]] = {}
        self._pure: dict[int, bool] = {}

    def read(self, function: FunctionScope, line_start: int, line_end: int) -> KeyCheck:
        """What the one key recovery on a line of ``function`` would need.

        Nothing is read when the line has no recovery or more than one, when the
        call's brackets never close or lie outside the function, and when the
        budget is used up.
        """
        source = self._source
        if not self._spend(line_end - line_start):
            return _UNREAD
        calls = list(_RECOVERY.finditer(source, line_start, line_end))
        if len(calls) != 1:
            return _UNREAD
        call = calls[0]
        brackets = bracket_map(source)
        open_index = call.end() - 1
        close_index = brackets.close_of(open_index)
        if close_index is None or close_index - open_index > MAX_CALL_SPAN:
            return _UNREAD
        if not function.body_start < call.start() or not close_index < function.body_end:
            return _UNREAD
        # The form costs little to read, so it is read first and is not lost
        # when reading the signer uses the budget up.
        form, carried_by = self._form(function, brackets, call.group("name"), open_index)
        signer, name, only_compared = self._signer(
            function, brackets, call.start(), close_index + 1
        )
        if signer != NAMED or form != BYTES:
            return KeyCheck(signer, name, form, carried_by)
        return KeyCheck(
            signer,
            name,
            form,
            carried_by,
            self._hash_name(brackets, call.start(), open_index),
            only_compared,
            self._is_pure(function),
        )

    def _spend(self, cost: int) -> bool:
        """Take ``cost`` characters of scanning from the budget; ``False`` when it is used up."""
        if cost > self._budget:
            self._budget = 0
            return False
        self._budget -= cost
        return True

    def _form(
        self, function: FunctionScope, brackets: BracketMap, called: str, open_index: int
    ) -> tuple[str, tuple[str, ...]]:
        """How the signature reaches the recovery, from the parameters of its function."""
        if not function.is_entry or called not in _KNOWN_CALLS:
            return NOT_READ, ()
        spans = brackets.argument_spans(open_index)
        if spans is None:
            return NOT_READ, ()
        parameters = self._parameters_of(function, brackets)
        if not parameters:
            return NOT_READ, ()
        source = self._source
        if len(spans) in _BYTES_COUNTS:
            start, end = spans[-1]
            last = _NAME_ONLY.fullmatch(source, start, end) if _short(start, end) else None
            if last is not None and parameters.get(last.group("name")) == "bytes":
                return BYTES, (last.group("name"),)
            return NOT_READ, ()
        if len(spans) not in _VALUE_COUNTS:
            return NOT_READ, ()
        names: list[str] = []
        for start, end in spans[-2:]:
            value = _VALUE.fullmatch(source, start, end) if _short(start, end) else None
            if value is None:
                return NOT_READ, ()
            kind = parameters.get(value.group("name"), "")
            if value.group("index") is None:
                fixed = kind == "bytes32"
            else:
                fixed = _ARRAY_OF_VALUES.fullmatch(kind) is not None
            if not fixed:
                return NOT_READ, ()
            if value.group("name") not in names:
                names.append(value.group("name"))
        return FIXED_VALUES, tuple(names)

    def _hash_name(self, brackets: BracketMap, at: int, open_index: int) -> str:
        """The hash a recovery that takes its signature as bytes is given, when it is one name.

        ``at`` is where the name of the call is written. With two arguments the
        hash is the first. With one, the call is written on the hash, which is
        then everything before the dot. ``""`` for a hash that is not one plain
        name or a member of one.
        """
        source = self._source
        spans = brackets.argument_spans(open_index)
        if spans is None or len(spans) not in _BYTES_COUNTS:
            return ""
        if len(spans) == 2:
            start, end = spans[0]
        else:
            chain = _chain_start(source, brackets, at)
            if chain is None or chain == at:
                return ""
            start, end = chain, _skip_space_back(source, at - 1)
        if not _short(start, end) or not self._spend(end - start):
            return ""
        path = _PATH_ONLY.fullmatch(source, start, end)
        return "" if path is None else "".join(path.group("path").split())

    def _is_pure(self, function: FunctionScope) -> bool:
        """Whether ``pure`` is among the words between a function's parameters and its body."""
        if function.start in self._pure:
            return self._pure[function.start]
        found = False
        if self._spend(function.body_start - function.header_start):
            found = (
                _PURE.search(self._source, function.header_start, function.body_start) is not None
            )
        self._pure[function.start] = found
        return found

    def _parameters_of(self, function: FunctionScope, brackets: BracketMap) -> dict[str, str]:
        """Parameter name -> its type without spaces, for the named parameters of a function.

        A name that two parameters share is left out, as is a parameter whose
        text is too long to be a type and a name.
        """
        if function.start in self._parameters:
            return self._parameters[function.start]
        source = self._source
        found: dict[str, str] = {}
        repeated: set[str] = set()
        open_index = source.find("(", function.start, function.header_start)
        spans = None
        if open_index != -1 and self._spend(function.header_start - function.start):
            spans = brackets.argument_spans(open_index)
        for start, end in spans or ():
            parameter = _PARAMETER.fullmatch(source, start, end) if _short(start, end) else None
            if parameter is None:
                continue
            words = [word for word in parameter.group("words").split() if word not in _NOT_A_NAME]
            if len(words) != 1:
                continue
            if words[0] in found:
                repeated.add(words[0])
            found[words[0]] = "".join(parameter.group("type").split())
        for name in repeated:
            del found[name]
        self._parameters[function.start] = found
        return found

    def _signer(
        self, function: FunctionScope, brackets: BracketMap, at: int, end: int
    ) -> tuple[str, str, bool]:
        """Whether the address recovered by the call from ``at`` to ``end`` is named.

        ``at`` is where the name of the call is written and ``end`` is the offset
        after its closing bracket. The third value says, for a named signer,
        whether the address is used for nothing but comparisons with that name
        and with ``address(0)``.
        """
        source = self._source
        start = _chain_start(source, brackets, at)
        if start is None or not self._spend(_LOOK_COST):
            return NOT_READ, "", False
        compared = _compared_at(source, start, end)
        if compared is not None:
            if compared.other == _NAME and self._required(function, brackets, compared):
                return NAMED, compared.name, True
            return NOT_READ, "", False
        table = _table_of(source, start, end)
        if table is not None:
            return FROM_SIGNATURE, table, False
        holder = self._holder(start, end)
        if holder is None:
            return NOT_READ, "", False
        return self._uses(function, brackets, *holder)

    def _holder(self, start: int, end: int) -> tuple[str, int, bool] | None:
        """The local that is given the value written from ``start`` to ``end``, and nothing else.

        With how many plain assignments to it the function may then have: one
        for ``address name = <value>;`` and none for a name declared in a tuple.
        And with whether the name is declared there as an ``address`` on its
        own: one that is not was declared elsewhere, such as among the values a
        function returns, or shares a tuple with other names.
        """
        source = self._source
        if _STATEMENT_END.match(source, end) is None:
            return None
        low = max(0, start - _LOOK_BACK_CHARS)
        before = source[low:start]
        back = before[::-1]
        assigned = _ASSIGNED_BEFORE.match(back)
        if assigned is not None and (assigned.end() < len(before) or low == 0):
            declared = _ADDRESS_BEFORE.match(back, assigned.end()) is not None
            return assigned.group("name")[::-1], 1, declared
        in_tuple = _TUPLE_BEFORE.search(before)
        if in_tuple is not None:
            # The other names of the tuple, such as an error, are used on their own.
            return in_tuple.group("name"), 0, False
        return None

    def _uses(
        self,
        function: FunctionScope,
        brackets: BracketMap,
        holder: str,
        writes: int,
        declared: bool,
    ) -> tuple[str, str, bool]:
        """What the function does with the local that holds the recovered address.

        The third value is for a named signer: whether the local is declared
        here and is then only compared, with that name or with ``address(0)``.
        Its declaration is the one place it is written without a comparison.
        """
        source = self._source
        body = (function.body_start, function.body_end)
        if not self._spend(_BODY_READS * (body[1] - body[0])):
            return NOT_READ, "", False
        name = re.escape(holder)
        written = re.compile(rf"(?<![\w$.]){name}\s*(?::=|=(?!=))").findall(source, *body)
        if len(written) != writes:
            return NOT_READ, "", False
        uses = list(re.compile(rf"(?<![\w$.]){name}(?![\w$])").finditer(source, *body))
        if not self._spend(_LOOK_COST * len(uses)):
            return NOT_READ, "", False
        names: set[str] = set()
        tables: list[str] = []
        uncompared = 0
        refused = False
        for use in uses:
            compared = _compared_at(source, use.start(), use.end())
            if compared is None:
                table = _table_of(source, use.start(), use.end())
                if table is not None:
                    tables.append(table)
                uncompared += 1
                continue
            if compared.other == _ZERO:
                continue
            if compared.other == _OTHER:
                return NOT_READ, "", False
            required = self._required(function, brackets, compared)
            if required is None:
                return NOT_READ, "", False
            if required:
                names.add(compared.name)
            else:
                refused = True
        if len(names) == 1 and not tables:
            return NAMED, names.pop(), declared and uncompared == 1 and not refused
        if not names and tables:
            return FROM_SIGNATURE, tables[0], False
        return NOT_READ, "", False

    def _required(
        self, function: FunctionScope, brackets: BracketMap, compared: _Compared
    ) -> bool | None:
        """Whether a comparison is a requirement: nothing passes unless the two are equal.

        ``False`` for a refusal, which lets through everything but an equal
        pair. ``None`` when the statement the comparison is in is not one of
        those that are read, or starts further back than is looked.
        """
        source = self._source
        floor = function.body_start + 1
        low = max(floor, compared.at - _STATEMENT_CHARS)
        cut = max(source.rfind(mark, low, compared.at) for mark in ";{}")
        if cut == -1 and low > floor:
            return None
        head = _HEAD.match(source, cut + 1 if cut != -1 else low, compared.at)
        word = head.group("word") if head is not None else None
        if word in _REQUIRING:
            return compared.equal
        if word != "if" or head is None:
            return None
        open_index = head.end()
        close_index = brackets.close_of(open_index)
        if close_index is None or not open_index < compared.at < close_index:
            return None
        if _BAILS.match(source, close_index + 1) is None:
            return None
        return not compared.equal


def _short(start: int, end: int) -> bool:
    """Whether a span is short enough to be one name or one parameter."""
    return end - start <= MAX_EXPRESSION_CHARS


def _back(source: str, at: int) -> str:
    """The characters just before offset ``at``, read backwards."""
    return source[max(0, at - _LOOK_BACK_CHARS) : at][::-1]


def _whole(found: re.Match[str], text: str, at: int) -> bool:
    """Whether a match on text read backwards stops before the look-back does.

    One that runs to where the look-back stops may be the end of something
    longer, unless the look-back reached the start of the source.
    """
    return found.end() < len(text) or at - len(text) == 0


def _compared_at(source: str, start: int, end: int) -> _Compared | None:
    """The comparison the value from ``start`` to ``end`` is one side of, or ``None``."""
    after = _OPERATOR_AFTER.match(source, end)
    if after is not None:
        equal = after.group("operator") == "=="
        at = after.start("operator")
        if _ZERO_AFTER.match(source, after.end()) is not None:
            return _Compared(_ZERO, "", equal, at)
        name = _NAME_AFTER.match(source, after.end())
        if name is not None:
            return _Compared(_NAME, "".join(name.group("path").split()), equal, at)
        return _Compared(_OTHER, "", equal, at)
    text = _back(source, start)
    before = _OPERATOR_BEFORE.match(text)
    if before is None:
        return None
    equal = before.group("operator") == "="
    at = start - before.end("operator")
    rest = text[before.end() :]
    if _ZERO_BEFORE.match(rest) is not None:
        return _Compared(_ZERO, "", equal, at)
    name = _NAME_BEFORE.match(rest)
    if name is not None and _whole(name, rest, start - before.end()):
        return _Compared(_NAME, "".join(name.group("path")[::-1].split()), equal, at)
    return _Compared(_OTHER, "", equal, at)


def _table_of(source: str, start: int, end: int) -> str | None:
    """What the value from ``start`` to ``end`` is the index of, as in ``table[value]``.

    ``""`` when it is a second index, as in ``table[other][value]``, or the
    name runs past the look-back. ``None`` when it is not an index: a value
    alone between square brackets is a list of one, not a look-up.
    """
    if _TABLE_AFTER.match(source, end) is None:
        return None
    text = _back(source, start)
    found = _TABLE_BEFORE.match(text)
    if found is None:
        return None
    path = found.group("path")
    if path is None or not _whole(found, text, start):
        return ""
    return "".join(path[::-1].split())


def _chain_start(source: str, brackets: BracketMap, at: int) -> int | None:
    """Where the expression a call is written on begins.

    ``at`` is where the name of the call is written, and is returned when the
    name follows no dot. Otherwise each member before it is stepped over, with
    its brackets: ``_hash(order).recover(`` begins at ``_hash``. ``None`` when
    a bracket never opens or spans too much, or after ``_MAX_CHAIN_LINKS`` members.
    """
    position = at
    for _ in range(_MAX_CHAIN_LINKS + 1):
        index = _skip_space_back(source, position - 1)
        if index < 0 or source[index] != ".":
            return position
        index = _skip_space_back(source, index - 1)
        if index < 0:
            return None
        if source[index] in ")]":
            open_index = brackets.open_of(index)
            if open_index is None or index - open_index > MAX_CALL_SPAN:
                return None
            index = _skip_space_back(source, open_index - 1)
            name_start = _skip_name_back(source, index) + 1
            position = name_start if name_start <= index else open_index
        else:
            name_start = _skip_name_back(source, index) + 1
            if name_start > index:
                return None
            position = name_start
    return None


def _skip_space_back(source: str, index: int) -> int:
    while index >= 0 and source[index].isspace():
        index -= 1
    return index


def _skip_name_back(source: str, index: int) -> int:
    while index >= 0 and (source[index].isalnum() or source[index] in "_$"):
        index -= 1
    return index


__all__ = [
    "BYTES",
    "FIXED_VALUES",
    "FORM_VALUES",
    "FROM_SIGNATURE",
    "NAMED",
    "NOT_READ",
    "SCAN_FACTOR",
    "SCAN_FIXED",
    "SIGNER_VALUES",
    "KeyCheck",
    "KeyCheckReader",
]
