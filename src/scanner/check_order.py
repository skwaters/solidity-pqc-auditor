"""Tell whether a signature check tries a key first or tests an account's code first.

A check that accepts a key holder or a contract signer does one of two things.

Key first, as OpenZeppelin's ``SignatureChecker`` did before 5.1:

    (address recovered, ECDSA.RecoverError error) = ECDSA.tryRecover(hash, signature);
    if (error == ECDSA.RecoverError.NoError && recovered == signer) return true;
    return isValidERC1271SignatureNow(signer, hash, signature);

A key holder's signature passes whether or not the address has code. An account
that keeps its key after it gets code, as EIP-7702 allows, is still open to that
key here.

Code first, as OpenZeppelin does since 5.1:

    if (signer.code.length == 0) {
        (address recovered, ECDSA.RecoverError err, ) = ECDSA.tryRecover(hash, signature);
        return err == ECDSA.RecoverError.NoError && recovered == signer;
    } else {
        return isValidERC1271SignatureNow(signer, hash, signature);
    }

An account with code is asked through ERC-1271, and its key is not tried.

The order is read in the function where the two checks come together: a function
with a line that leads to a key recovery and to no ERC-1271 check, and another
line that leads to an ERC-1271 check and to no key recovery. A line leads to a
check when a finding of that kind is on it, or a call on it reaches one.

* ``CODE_FIRST``: a test of an account's code is written before both lines.
* ``KEY_FIRST``: no such test is, and the key line comes before the contract line.
* Otherwise the order is not read.

A test of an account's code is ``.code.length``, ``.codehash``,
``extcodesize(...)``, ``extcodehash(...)`` or ``isContract(...)`` in the body, or
a call in the body to a function of the sources that leads to no check, holds
one of these, and has a body of at most ``MAX_TEST_HELPER_CHARS`` characters,
as ``_hasCode`` and ``isContract`` helpers do.

A line outside such a function gets an order through its calls, when all that
leads from it to a check is calls to functions that lead to both kinds. Each of
those is a function where the two come together, or one that passes on in the
same way to functions that are. When they all have one order, it is the line's.
A line that also holds a check of its own, or calls a function that leads to one
kind only, brings the two together itself and is not put in order.

The match is textual, in source order. Which account a test is about is not
read, and neither is what the test guards: a test of another account's code, or
one that only chooses an error message, counts when it is written before the two
lines. Two checks on one line are not put in order.

The functions are read through the callables of ``Reading``, so this module
knows nothing of how calls are matched. Deterministic. Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field

KEY_FIRST = "KEY_FIRST"
"""The key recovery comes first, and no test of an account's code comes before it."""
CODE_FIRST = "CODE_FIRST"
"""A test of an account's code comes before the key recovery and the ERC-1271 check."""
NOT_READ = "NOT_READ"
"""No order was read for the finding."""

ORDER_VALUES: tuple[str, ...] = (KEY_FIRST, CODE_FIRST, NOT_READ)

MAX_TEST_HELPER_CHARS = 512
"""Longest body of a called function that is taken for a test of an account's code.

``isContract`` and ``_hasCode`` helpers are a few lines. A longer function that
looks at an account's code somewhere, as a token transfer helper does, is not a
test of the signer.
"""

MAX_FOLLOWED_FUNCTIONS = 32
"""Most functions looked at, through calls, for the order of one line."""

_CODE_TEST = re.compile(
    r"\.\s*code\s*\.\s*length\b"
    r"|\.\s*codehash\b"
    r"|(?<![\w$.])(?:extcodesize|extcodehash)\s*\("
    r"|(?<![\w$])_?isContract\s*\("
)


@dataclass(frozen=True)
class Reading:
    """How the functions of the sources are read. A function is named by its index.

    Attributes:
        cost_of: What reading a function costs, in characters of scanning.
        body_of: The prepared source of a function, and where its body starts
            and ends in it.
        line_start_of: The offset at which the line of an offset starts, in the
            source of a function.
        calls_of: Each call a function makes: the offset it is written at and
            the functions it reaches. A modifier named in the header is a call
            written before the body.
        finds_of: Each check found in a function: the offset it is written at,
            whether it is a key recovery, and whether it is an ERC-1271 check.
        leads_to_key: The functions that hold or reach a key recovery.
        leads_to_contract: The functions that hold or reach an ERC-1271 check.
    """

    cost_of: Callable[[int], int]
    body_of: Callable[[int], tuple[str, int, int]]
    line_start_of: Callable[[int, int], int]
    calls_of: Callable[[int], Iterable[tuple[int, Collection[int]]]]
    finds_of: Callable[[int], Iterable[tuple[int, bool, bool]]]
    leads_to_key: Collection[int]
    leads_to_contract: Collection[int]


@dataclass(frozen=True)
class Placed:
    """An order, and the function it was read in.

    Attributes:
        order: ``KEY_FIRST`` or ``CODE_FIRST``.
        function: The function where the two checks come together.
    """

    order: str
    function: int


@dataclass
class _Line:
    """One line of a function that leads to a check.

    Attributes:
        first: The offset of the first thing on it that leads to a check.
        key: Whether it leads to a key recovery.
        contract: Whether it leads to an ERC-1271 check.
        both: The functions its calls reach that lead to both kinds.
        direct: Whether it leads to a check in another way than through one of
            ``both``: a check is found on it, or a call on it reaches a
            function that leads to one kind only.
    """

    first: int
    key: bool = False
    contract: bool = False
    both: set[int] = field(default_factory=set)
    direct: bool = False


@dataclass(frozen=True)
class _Function:
    """What was read of one function.

    Attributes:
        lines: Offset of a line's start -> the line, for each line that leads to a check.
        together: Whether the two checks come together in it.
        order: The order read in it, when they do and it could be read.
    """

    lines: dict[int, _Line]
    together: bool
    order: str | None


class CheckOrders:
    """The order of the two checks, for the lines of some sources.

    Everything is worked out on first use and kept. Reading is charged to a
    budget in characters; past it no order is read.
    """

    def __init__(self, reading: Reading, budget: int) -> None:
        self._reading = reading
        self._budget = budget
        self._functions: dict[int, _Function | None] = {}
        self._tests: dict[int, bool] = {}

    def of_line(self, function: int, line_start: int) -> Placed | None:
        """The order for the line of ``function`` that starts at ``line_start``.

        ``None`` when the line leads to no check, when it leads to one kind in a
        function where the two do not come together, when it brings the two
        together itself, and when no one order could be read.
        """
        read = self._function(function)
        line = read.lines.get(line_start) if read is not None else None
        if read is None or line is None:
            return None
        if line.key != line.contract:
            return Placed(read.order, function) if read.order is not None else None
        return None if line.direct else self._through(line.both)

    def _spend(self, cost: int) -> bool:
        """Take ``cost`` characters from the budget; ``False`` when it is used up."""
        if cost > self._budget:
            self._budget = 0
            return False
        self._budget -= cost
        return True

    def _through(self, targets: Collection[int]) -> Placed | None:
        """The one order of the functions ``targets`` lead to, where the two checks come together.

        A function in which they do not is passed through to the functions its
        own lines reach that lead to both kinds. ``None`` when two orders are
        found, when one could not be read, when a function brings both kinds
        together on one line of its own or passes on to nothing, and past
        ``MAX_FOLLOWED_FUNCTIONS``.
        """
        queue = sorted(set(targets))
        seen = set(queue)
        found: Placed | None = None
        position = 0
        while position < len(queue):
            if position >= MAX_FOLLOWED_FUNCTIONS:
                return None
            index = queue[position]
            position += 1
            read = self._function(index)
            if read is None:
                return None
            if read.together:
                if read.order is None or (found is not None and found.order != read.order):
                    return None
                found = found or Placed(read.order, index)
                continue
            passes_on = False
            for line in read.lines.values():
                if not (line.key and line.contract):
                    continue
                if line.direct:
                    return None
                passes_on = True
                for target in sorted(line.both - seen):
                    seen.add(target)
                    queue.append(target)
            if not passes_on:
                return None
        return found

    def _function(self, index: int) -> _Function | None:
        """What is read of function ``index``; ``None`` past the budget."""
        if index in self._functions:
            return self._functions[index]
        read: _Function | None = None
        if self._spend(self._reading.cost_of(index)):
            read = self._read(index)
        self._functions[index] = read
        return read

    def _read(self, index: int) -> _Function:
        reading = self._reading
        source, body_start, body_end = reading.body_of(index)
        lines: dict[int, _Line] = {}
        test = _CODE_TEST.search(source, body_start, body_end)
        first_test = test.start() if test is not None else None
        for offset, targets in reading.calls_of(index):
            key = any(target in reading.leads_to_key for target in targets)
            contract = any(target in reading.leads_to_contract for target in targets)
            if key or contract:
                line = self._line(lines, index, offset, key, contract)
                for target in targets:
                    to_key = target in reading.leads_to_key
                    to_contract = target in reading.leads_to_contract
                    if to_key and to_contract:
                        line.both.add(target)
                    elif to_key or to_contract:
                        line.direct = True
            elif (
                offset >= body_start
                and (first_test is None or offset < first_test)
                and any(self._tests_code(target) for target in sorted(targets))
            ):
                first_test = offset
        for offset, key, contract in reading.finds_of(index):
            if key or contract:
                self._line(lines, index, offset, key, contract).direct = True
        together, order = _order(lines, first_test)
        return _Function(lines, together, order)

    def _line(
        self, lines: dict[int, _Line], index: int, offset: int, key: bool, contract: bool
    ) -> _Line:
        """The line of ``offset``, with one more thing on it that leads to a check."""
        start = self._reading.line_start_of(index, offset)
        line = lines.get(start)
        if line is None:
            line = lines[start] = _Line(offset)
        line.first = min(line.first, offset)
        line.key = line.key or key
        line.contract = line.contract or contract
        return line

    def _tests_code(self, index: int) -> bool:
        """Whether function ``index`` is a short function that looks at an account's code."""
        if index not in self._tests:
            source, body_start, body_end = self._reading.body_of(index)
            self._tests[index] = (
                body_end - body_start <= MAX_TEST_HELPER_CHARS
                and self._spend(body_end - body_start)
                and _CODE_TEST.search(source, body_start, body_end) is not None
            )
        return self._tests[index]


def _order(lines: dict[int, _Line], first_test: int | None) -> tuple[bool, str | None]:
    """Whether the two checks come together on ``lines``, and in which order.

    ``first_test`` is the offset of the first test of an account's code.
    """
    key = min(
        (start for start, line in lines.items() if line.key and not line.contract), default=-1
    )
    contract = min(
        (start for start, line in lines.items() if line.contract and not line.key), default=-1
    )
    if key < 0 or contract < 0:
        return False, None
    if first_test is not None and first_test < lines[min(key, contract)].first:
        return True, CODE_FIRST
    return True, KEY_FIRST if key < contract else None


__all__ = [
    "CODE_FIRST",
    "KEY_FIRST",
    "MAX_FOLLOWED_FUNCTIONS",
    "MAX_TEST_HELPER_CHARS",
    "NOT_READ",
    "ORDER_VALUES",
    "CheckOrders",
    "Placed",
    "Reading",
]
