"""Which signers each signature check can accept: a key holder, a contract, or either.

``ecrecover`` and the ECDSA libraries return an address derived from a secp256k1
public key. A contract account has no such key, so it can never be the signer
they recover. An ERC-1271 call asks the signer contract, which chooses its own
scheme. This module says, for each finding of one source file, which of the two
the code around it offers.

The answer is worked out in three steps.

1. What the call on the line accepts, from its label and the line alone
   (``line_kind``).
2. Which function the line belongs to, and which functions call which. A call
   is matched by its name and its number of arguments, inside this one file.
3. For a key recovery: whether an external or public function of a contract
   reaches it without also reaching an ERC-1271 check. The same in reverse for
   an ERC-1271 check.

What this cannot see is stated in each answer: a function in another file, a
call made through a variable, and whether two checks that one function reaches
are about the same signer.

Functions here expect prepared source (comments stripped, strings masked).
Deterministic. Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from scanner.brackets import BracketMap, bracket_map
from scanner.functions import (
    CONSTRUCTOR,
    FALLBACK,
    FILE_LEVEL,
    IDENTIFIER,
    LIBRARY,
    MODIFIER,
    RECEIVE,
    FunctionScope,
    find_containers,
    find_functions,
    function_index_at_line,
)
from scanner.limits import MAX_NOTE_NAME_CHARS

# What the call on one line accepts.
KEY = "KEY"
CONTRACT = "CONTRACT"
EITHER = "EITHER"
CALLEE = "CALLEE"
NO_ACCOUNT = "NO_ACCOUNT"

# The answer for a finding. ``schemas.audit_schema.SignerSupport`` has the same values.
KEY_ONLY = "KEY_ONLY"
CONTRACT_ONLY = "CONTRACT_ONLY"
KEY_OR_CONTRACT = "KEY_OR_CONTRACT"
CALLERS_UNKNOWN = "CALLERS_UNKNOWN"
NOT_REACHED = "NOT_REACHED"
CALLEE_DECIDES = "CALLEE_DECIDES"
NOT_APPLICABLE = "NOT_APPLICABLE"
NOT_ASSESSED = "NOT_ASSESSED"

SUPPORT_VALUES: tuple[str, ...] = (
    KEY_ONLY,
    CONTRACT_ONLY,
    KEY_OR_CONTRACT,
    CALLERS_UNKNOWN,
    NOT_REACHED,
    CALLEE_DECIDES,
    NOT_APPLICABLE,
    NOT_ASSESSED,
)

_CHECKER_LABELS = ("SignatureChecker.", "SignatureCheckerLib.")

# Every label the scanner reports, with what its call accepts. A test compares
# the keys with ``scanner_patterns()``, so a new label must be given a kind.
LABEL_KINDS: dict[str, str] = {
    "ecrecover": KEY,
    "0x01": KEY,
    "ECDSA.": KEY,
    "SignatureChecker.": EITHER,
    "SignatureCheckerLib.": EITHER,
    "Permit2.": EITHER,
    "isValidSignature": CONTRACT,
    "permit": CALLEE,
    "ERC721.permit": CALLEE,
    "P256.": NO_ACCOUNT,
    "WebAuthn.": NO_ACCOUNT,
    "FCL_ecdsa.": NO_ACCOUNT,
    "verifyNative": NO_ACCOUNT,
    "verifySolidity": NO_ACCOUNT,
    "P256.verify": NO_ACCOUNT,
    "P256.recovery": NO_ACCOUNT,
    "RSA.": NO_ACCOUNT,
    "0x05": NO_ACCOUNT,
    "0x06": NO_ACCOUNT,
    "0x07": NO_ACCOUNT,
    "0x08": NO_ACCOUNT,
    "0x0b": NO_ACCOUNT,
    "0x0c": NO_ACCOUNT,
    "0x0d": NO_ACCOUNT,
    "0x0e": NO_ACCOUNT,
    "0x0f": NO_ACCOUNT,
    "0x10": NO_ACCOUNT,
    "0x11": NO_ACCOUNT,
    "0x100": NO_ACCOUNT,
}

# The members of the signature checker libraries. One with ``ERC1271`` in its
# name skips the key recovery and only asks the signer contract.
_CHECKER_MEMBER = re.compile(r"(?<![\w$])(?:is|are)Valid(?P<middle>\w*?)Signatures?Now\w*")
# A call, with what it is made on when that is a plain name: ``f(``, ``name.f(``, or
# ``.f(`` after something else, such as a closing bracket. Call options, as in
# ``this.f{value: 1}(``, may stand before the arguments.
_CALL = re.compile(
    rf"(?<![\w$])(?:(?P<receiver>{IDENTIFIER})\s*\.\s*|(?P<dot>\.)\s*)?(?P<name>{IDENTIFIER})\s*"
    r"(?P<options>\{[^{}]*\}\s*)?\("
)
# Where a check of the other kind is: the name of its source and its 1-based line.
_Sink = tuple[str, int]
_NAME = re.compile(rf"(?<![\w$]){IDENTIFIER}")
_SPACE = re.compile(r"\s*")

_KEY_TEXT = "Recovers the signer of a secp256k1 signature"
_CONTRACT_TEXT = "Asks the signer contract through ERC-1271"
_OTHER_CHECK = {KEY: "an ERC-1271 check", CONTRACT: "a key recovery"}
_NO_OTHER_CHECK = {KEY: "no ERC-1271 check", CONTRACT: "no key recovery"}
_ALONE = {
    KEY: "a contract account cannot be the signer this line recovers",
    CONTRACT: "only a contract signer can pass this line",
}

_DIRECT: dict[str, tuple[str, str]] = {
    EITHER: (
        KEY_OR_CONTRACT,
        "The called code accepts a secp256k1 signature from a key holder, or asks a "
        "contract signer through ERC-1271.",
    ),
    CALLEE: (
        CALLEE_DECIDES,
        "Passes v, r and s to another contract, which decides how to check them. "
        "The three values hold one 65-byte signature.",
    ),
    NO_ACCOUNT: (
        NOT_APPLICABLE,
        "Works on a key, a proof or a number passed to it. No account is recovered or asked.",
    ),
}
# How a line whose answer is direct is described when the deployed contract does not reach it.
_UNREACHED_DIRECT = {
    EITHER: "Calls a checker that accepts a key holder or a contract signer",
    CALLEE: "Passes v, r and s to another contract",
}
_UNKNOWN_LABEL_NOTE = "This kind of finding has no signer answer."
_NO_FUNCTION_NOTE = "The function this line belongs to could not be determined."


@dataclass(frozen=True)
class SignerAnswer:
    """The answer for one finding.

    Attributes:
        support: One of ``SUPPORT_VALUES``.
        note: One or two sentences that say what the answer rests on.
    """

    support: str
    note: str


def line_kind(matched_pattern: str, prepared_line: str) -> str | None:
    """What the call behind a finding accepts, or ``None`` for a label not known here.

    ``prepared_line`` is the finding's line. It only matters for the signature
    checker libraries, whose ERC-1271-only members ask a contract and nothing else.
    """
    kind = LABEL_KINDS.get(matched_pattern)
    if kind == EITHER and matched_pattern in _CHECKER_LABELS:
        members = [match.group("middle") for match in _CHECKER_MEMBER.finditer(prepared_line)]
        if members and all("ERC1271" in middle for middle in members):
            return CONTRACT
    return kind


def assess_signer_support(
    prepared_source: str, findings: Sequence[tuple[int, str]]
) -> list[SignerAnswer]:
    """The signer answer for each finding of one prepared source, in the order given.

    Args:
        prepared_source: The source the findings are from, comments stripped and
            strings masked.
        findings: ``(0-based line index, matched_pattern)`` of each finding.
    """
    answers = _assess({"": prepared_source}, {"": findings}, None)
    assert answers is not None  # only a set can lack its entry contract
    return answers[""]


def assess_signer_support_in_set(
    prepared_sources: Mapping[str, str],
    findings: Mapping[str, Sequence[tuple[int, str]]],
    entry_contract: str,
) -> dict[str, list[SignerAnswer]] | None:
    """The signer answer for each finding of a set, seen from one deployed contract.

    Calls are followed across every source. The entry points are the external
    and public functions of ``entry_contract`` and of the contracts it inherits;
    a function of another contract in the set is reached only through a call.

    Args:
        prepared_sources: Source name to prepared source, for every source whose
            functions may be called.
        findings: Source name to ``(0-based line index, matched_pattern)`` of
            each of its findings. Every name is one of ``prepared_sources``.
        entry_contract: The name of the deployed contract.

    Returns:
        Source name to the answers for its findings, in the order given, or
        ``None`` when an answer needs the entry points and no source declares
        ``entry_contract``. A declared name is always an identifier, so a name
        that is not one is never found and never reaches a note.
    """
    return _assess(prepared_sources, findings, entry_contract)


def _assess(
    sources: Mapping[str, str],
    findings: Mapping[str, Sequence[tuple[int, str]]],
    entry_contract: str | None,
) -> dict[str, list[SignerAnswer]] | None:
    kinds: dict[str, list[str | None]] = {}
    line_starts: dict[str, list[int]] = {}
    for name, found in findings.items():
        line_starts[name] = _line_starts(sources[name])
        kinds[name] = [
            line_kind(pattern, _line_text(sources[name], line_starts[name], line_index))
            for line_index, pattern in found
        ]
    # A file on its own has no known entry points for a library, so a call that
    # accepts either kind, or passes the signature on, keeps its direct answer
    # there. In a deployed contract's set such a line is first asked whether the
    # contract reaches it.
    placed: tuple[str, ...] = (KEY, CONTRACT)
    if entry_contract is not None:
        placed = (KEY, CONTRACT, EITHER, CALLEE)
    if not any(kind in placed for found in kinds.values() for kind in found):
        return {name: [_direct_answer(kind) for kind in found] for name, found in kinds.items()}
    units = _units(sources)
    functions = [function for unit in units.values() for function in unit.functions]
    if entry_contract is None:
        entries: list[int] | None = [
            index for index, function in enumerate(functions) if function.is_entry
        ]
        wording = _FILE_WORDING
    else:
        entries = _deployed_entries(sources, functions, entry_contract)
        wording = _set_wording(entry_contract)
    if entries is None:
        return None
    owners: dict[str, list[int | None]] = {}
    sinks: dict[str, dict[int, tuple[str, int]]] = {KEY: {}, CONTRACT: {}}
    for name, found in findings.items():
        unit = units[name]
        owners[name] = []
        for (line_index, _pattern), kind in zip(found, kinds[name], strict=True):
            owner = None
            if kind in placed:
                start, end = _line_span(sources[name], line_starts[name], line_index)
                local = function_index_at_line(unit.functions, unit.starts, start, end)
                if local is not None:
                    owner = unit.first + local
                    if kind in sinks:
                        sinks[str(kind)].setdefault(owner, (name, line_index + 1))
            owners[name].append(owner)
    reach = _Reach(units, functions)
    paths = {kind: _Paths(reach, entries, sinks[_other(kind)]) for kind in (KEY, CONTRACT)}
    reached = paths[KEY].from_entries
    answers: dict[str, list[SignerAnswer]] = {}
    for name in findings:
        answers[name] = []
        for kind, owner in zip(kinds[name], owners[name], strict=True):
            if kind not in (KEY, CONTRACT):
                if kind in placed and owner is not None and owner not in reached:
                    where = f"{_UNREACHED_DIRECT[str(kind)]} in {_describe(functions[owner])}"
                    answers[name].append(
                        SignerAnswer(wording.unreached, f"{where}. {wording.unreached_text}")
                    )
                else:
                    answers[name].append(_direct_answer(kind))
            elif owner is None:
                answers[name].append(SignerAnswer(NOT_ASSESSED, _NO_FUNCTION_NOTE))
            else:
                answers[name].append(
                    _path_answer(kind, owner, name, functions, paths[kind], wording)
                )
    return answers


@dataclass(frozen=True)
class _Unit:
    """The functions of one source and where they sit among those of the whole set.

    Attributes:
        source: The prepared source.
        functions: Its functions, in source order.
        starts: The ``start`` of each of them.
        first: The index of its first function among the functions of every source.
    """

    source: str
    functions: list[FunctionScope]
    starts: list[int]
    first: int


def _units(sources: Mapping[str, str]) -> dict[str, _Unit]:
    """The functions of each source, the sources taken in name order."""
    units: dict[str, _Unit] = {}
    first = 0
    for name in sorted(sources):
        functions = find_functions(sources[name])
        units[name] = _Unit(sources[name], functions, [f.start for f in functions], first)
        first += len(functions)
    return units


@dataclass(frozen=True)
class _Wording:
    """The parts of a note that differ between one file and a deployed contract's set.

    Attributes:
        every: How "every entry point that reaches this line" is said.
        unreached: The answer for a check no entry point reaches.
        unreached_text: The sentence that goes with it.
        reach_first: Whether a check no entry point reaches gets that answer even
            when its own function holds or reaches a check of the other kind.
    """

    every: str
    unreached: str
    unreached_text: str
    reach_first: bool


_FILE_WORDING = _Wording(
    every="Every external or public function in this file that reaches this line",
    unreached=CALLERS_UNKNOWN,
    unreached_text=(
        "No external or public function of a contract in this file reaches it, so what "
        "its callers accept is not known."
    ),
    reach_first=False,
)


def _set_wording(entry_contract: str) -> _Wording:
    name = _cut(entry_contract)
    return _Wording(
        every=f"Every external or public function of {name} that reaches this line",
        unreached=NOT_REACHED,
        unreached_text=(
            f"No external or public function of {name}, or of a contract it inherits, reaches it."
        ),
        reach_first=True,
    )


def _deployed_entries(
    sources: Mapping[str, str], functions: list[FunctionScope], entry_contract: str
) -> list[int] | None:
    """The entry points of a deployed contract, nearest contract first.

    These are the exposed functions of ``entry_contract`` and of every contract
    it inherits, by name. A function is left out when a contract nearer the
    deployed one defines a function of the same name and parameter types, which
    overrides it. ``None`` when no source declares ``entry_contract``.
    """
    bases: dict[str, list[str]] = {}
    for name in sorted(sources):
        for container in find_containers(sources[name]):
            bases.setdefault(container.name, []).extend(container.bases)
    if entry_contract not in bases:
        return None
    depth = {entry_contract: 0}
    queue = [entry_contract]
    position = 0
    while position < len(queue):
        current = queue[position]
        position += 1
        for base in bases.get(current, ()):
            if base not in depth:
                depth[base] = depth[current] + 1
                queue.append(base)
    candidates: list[tuple[int, int]] = []
    nearest: dict[tuple[str, str, tuple[str, ...]], int] = {}
    for index, function in enumerate(functions):
        level = depth.get(function.container_name) if function.container_name else None
        if level is None or not function.is_exposed:
            continue
        if not function.is_entry and function.container_name != entry_contract:
            # A library is an entry point only when it is the deployed code itself.
            continue
        candidates.append((level, index))
        key = (function.kind, function.name, function.parameter_types)
        nearest[key] = min(level, nearest.get(key, level))
    entries: list[int] = []
    for level, index in sorted(candidates):
        function = functions[index]
        key = (function.kind, function.name, function.parameter_types)
        if function.kind == CONSTRUCTOR or level == nearest[key]:
            entries.append(index)
    return entries


def _other(kind: str) -> str:
    return CONTRACT if kind == KEY else KEY


def _direct_answer(kind: str | None) -> SignerAnswer:
    """The answer for a finding that needs no look at the functions around it."""
    if kind is None or kind not in _DIRECT:
        return SignerAnswer(NOT_ASSESSED, _UNKNOWN_LABEL_NOTE)
    support, note = _DIRECT[kind]
    return SignerAnswer(support, note)


def _path_answer(
    kind: str,
    owner: int,
    source_name: str,
    functions: list[FunctionScope],
    paths: _Paths,
    wording: _Wording,
) -> SignerAnswer:
    """The answer for a key recovery or an ERC-1271 check inside function ``owner``."""
    text = _KEY_TEXT if kind == KEY else _CONTRACT_TEXT
    other = _OTHER_CHECK[kind]
    scope = functions[owner]
    unreached = SignerAnswer(
        wording.unreached, f"{text} in {_describe(scope)}. {wording.unreached_text}"
    )
    if wording.reach_first and owner not in paths.from_entries:
        return unreached
    other_sink = paths.reaches_other.get(owner)
    if other_sink is not None:
        other_source, other_line = other_sink
        verb = "holds" if owner in paths.other_sinks else "reaches"
        where = f"(line {other_line})" if other_source == source_name else "in another source"
        return SignerAnswer(
            KEY_OR_CONTRACT,
            f"{text}. {_sentence_start(_describe(scope))} also {verb} {other} {where}.",
        )
    entry = paths.from_entries_without_other.get(owner)
    if entry is not None:
        alone = KEY_ONLY if kind == KEY else CONTRACT_ONLY
        return SignerAnswer(
            alone,
            f"{text}. {_sentence_start(_describe(functions[entry]))} reaches this line and "
            f"{_NO_OTHER_CHECK[kind]}: {_ALONE[kind]}.",
        )
    if owner in paths.from_entries:
        return SignerAnswer(KEY_OR_CONTRACT, f"{text}. {wording.every} also reaches {other}.")
    return unreached


def _sentence_start(text: str) -> str:
    """``text`` with its first letter in upper case and the rest as it is."""
    return text[:1].upper() + text[1:]


def _cut(name: str) -> str:
    """``name``, cut when it is too long to quote whole in a note."""
    return name if len(name) <= MAX_NOTE_NAME_CHARS else name[:MAX_NOTE_NAME_CHARS] + "..."


def _describe(scope: FunctionScope) -> str:
    """A short name for a function, as used in a note."""
    if scope.kind == CONSTRUCTOR:
        return "the constructor"
    if scope.kind == RECEIVE:
        return "the receive function"
    if scope.kind == FALLBACK or not scope.name:
        return "the fallback function"
    name = _cut(scope.name)
    if scope.kind == MODIFIER:
        return f"modifier {name}"
    if scope.container == LIBRARY:
        return f"library function {name}"
    if scope.container == FILE_LEVEL:
        return f"file-level function {name}"
    return f"function {name}"


# A call is followed to the functions it can mean, by where it is written:
#   ("file", name)        a file-level function
#   ("contract", name)    a function of any contract
#   ("library", name)     a function of any library
#   ("in", owner, name)   a function of the contract or library called ``owner``
#   ("modifier", name)    a modifier
_Target = tuple[str, ...]
# A call as written: what it can mean, how many arguments it has (``ANY_COUNT``
# when they cannot be counted), and whether what it is written on may be passed
# as one more argument, as ``using L for T`` does.
_Call = tuple[_Target, int, bool]
ANY_COUNT = -1


class _Reach:
    """Calls between the functions of the sources, matched by name.

    A function calls a name when the name is followed by ``(`` in its body, or
    when its header names a modifier. What the name can mean depends on how the
    call is written:

    * ``f(...)`` and ``this.f(...)``: a function of a contract when the caller is
      in a contract, a function of the caller's own library when it is in a
      library, and a file-level function either way.
    * ``super.f(...)``: a function of a contract.
    * ``Name.f(...)``, where a contract or library called ``Name`` is in the
      sources: a function of ``Name``.
    * ``value.f(...)`` on anything else: a function of a library or a file-level
      function, as ``using L for T`` attaches. It is not followed into a
      contract, because that is how a call to another contract is written.

    Among the functions a name can mean, a call reaches those with as many
    parameters as it has arguments. A call written on a value also reaches a
    library or file-level function with one parameter more, which is how
    ``using L for T`` passes the value. Arguments named in braces count as
    their names. A call whose arguments cannot be counted reaches every
    function of the name.
    """

    def __init__(self, units: Mapping[str, _Unit], functions: list[FunctionScope]) -> None:
        self._functions = functions
        self._by_name: dict[_Target, list[int]] = {}
        self._by_count: dict[tuple[_Target, int], list[int]] = {}
        owners: set[str] = set()
        modifiers: set[str] = set()
        names: set[str] = set()
        for index, function in enumerate(functions):
            if not function.name:
                continue
            if function.container_name:
                owners.add(function.container_name)
            if function.kind == MODIFIER:
                modifiers.add(function.name)
            else:
                names.add(function.name)
            count = len(function.parameter_types)
            for target in self._targets_of(function):
                self._by_name.setdefault(target, []).append(index)
                self._by_count.setdefault((target, count), []).append(index)
        self.calls: list[set[_Call]] = [set() for _ in functions]
        for unit in units.values():
            self._read_calls(unit, names, owners)
            if modifiers:
                self._read_modifiers(unit, modifiers)
        self.callers: dict[_Call, list[int]] = {}
        for index, calls in enumerate(self.calls):
            for call in calls:
                self.callers.setdefault(call, []).append(index)

    @staticmethod
    def _targets_of(function: FunctionScope) -> list[_Target]:
        """The ways a call can be written that reach ``function``."""
        if function.kind == MODIFIER:
            return [("modifier", function.name)]
        targets: list[_Target] = []
        if function.container == FILE_LEVEL:
            targets.append(("file", function.name))
        elif function.container == LIBRARY:
            targets.append(("library", function.name))
        else:
            targets.append(("contract", function.name))
        if function.container_name:
            targets.append(("in", function.container_name, function.name))
        return targets

    def _read_calls(self, unit: _Unit, names: set[str], owners: set[str]) -> None:
        brackets: BracketMap | None = None
        for call in _CALL.finditer(unit.source):
            name = call.group("name")
            if name not in names:
                continue
            local = bisect_right(unit.starts, call.start()) - 1
            if local < 0:
                continue
            caller = unit.functions[local]
            if not caller.body_start < call.start() < caller.body_end:
                continue
            receiver = call.group("receiver")
            if call.group("options") and receiver != "this":
                # Options are written only on a call to a contract, and the one
                # contract this reads into is the caller's own.
                continue
            if brackets is None:
                brackets = bracket_map(unit.source)
            count = _argument_count(unit.source, brackets, call.end() - 1)
            on_a_value = False
            targets: tuple[_Target, ...]
            if receiver == "super":
                targets = (("contract", name),)
            elif receiver in owners:
                targets = (("in", str(receiver), name),)
            elif receiver is not None and receiver != "this" or call.group("dot"):
                targets = (("library", name), ("file", name))
                on_a_value = True
            elif caller.container == LIBRARY:
                targets = (("in", caller.container_name, name), ("file", name))
            elif caller.container == FILE_LEVEL:
                targets = (("file", name),)
            else:
                targets = (("contract", name), ("file", name))
            calls = self.calls[unit.first + local]
            calls.update((target, count, on_a_value) for target in targets)

    def _read_modifiers(self, unit: _Unit, modifiers: set[str]) -> None:
        for local, function in enumerate(unit.functions):
            if function.kind == MODIFIER:
                continue
            for name in _NAME.finditer(unit.source, function.header_start, function.body_start):
                if name.group() in modifiers:
                    self.calls[unit.first + local].add(
                        (("modifier", name.group()), ANY_COUNT, False)
                    )

    def forward(self, seeds: Iterable[int]) -> dict[int, int]:
        """Function index -> the seed it is reached from, for every function reached.

        Seeds are taken in the order given, so the seed recorded for a function
        is the earliest one that reaches it in the fewest calls.
        """
        return self._walk(seeds, self._called_by)

    def backward(self, seeds: Mapping[int, _Sink]) -> dict[int, _Sink]:
        """Function index -> the value of a seed it reaches, for each function that reaches one."""
        origins = self._walk(seeds, self._callers_of)
        return {index: seeds[origin] for index, origin in origins.items()}

    def _called_by(self, index: int, seen: set[_Call]) -> Iterable[int]:
        for call in sorted(self.calls[index]):
            if call in seen:
                continue
            seen.add(call)
            target, count, on_a_value = call
            if count == ANY_COUNT:
                yield from self._by_name.get(target, ())
                continue
            yield from self._by_count.get((target, count), ())
            if on_a_value:
                yield from self._by_count.get((target, count + 1), ())

    def _callers_of(self, index: int, seen: set[_Call]) -> Iterable[int]:
        function = self._functions[index]
        if not function.name:
            return
        count = len(function.parameter_types)
        for target in self._targets_of(function):
            for call in (
                (target, ANY_COUNT, False),
                (target, ANY_COUNT, True),
                (target, count, False),
                (target, count, True),
                (target, count - 1, True),
            ):
                if call not in seen:
                    seen.add(call)
                    yield from self.callers.get(call, ())

    @staticmethod
    def _walk(
        seeds: Iterable[int], step: Callable[[int, set[_Call]], Iterable[int]]
    ) -> dict[int, int]:
        origin: dict[int, int] = {}
        queue: list[int] = []
        for seed in seeds:
            if seed not in origin:
                origin[seed] = seed
                queue.append(seed)
        seen: set[_Call] = set()
        position = 0
        while position < len(queue):
            index = queue[position]
            position += 1
            for neighbour in step(index, seen):
                if neighbour not in origin:
                    origin[neighbour] = origin[index]
                    queue.append(neighbour)
        return origin


def _argument_count(source: str, brackets: BracketMap, open_index: int) -> int:
    """How many arguments the call opened at ``open_index`` has, or ``ANY_COUNT``.

    Arguments named in braces, as in ``f({a: 1, b: 2})``, count as their names.
    The count is not known when the bracket never closes, or when the braces
    are followed by more text inside the call.
    """
    spans = brackets.argument_spans(open_index)
    if spans is None:
        return ANY_COUNT
    count = _listed(source, spans)
    if count != 1:
        return count
    start, end = spans[0]
    first = _after_space(source, start, end)
    if source[first] != "{":
        return 1
    close_index = brackets.close_of(first)
    names = brackets.argument_spans(first)
    if close_index is None or names is None:
        return ANY_COUNT
    if _after_space(source, close_index + 1, end) != end:
        return ANY_COUNT
    return _listed(source, names)


def _listed(source: str, spans: list[tuple[int, int]]) -> int:
    """How many items a bracket holds: none when its one span is blank."""
    if len(spans) > 1:
        return len(spans)
    start, end = spans[0]
    return 0 if _after_space(source, start, end) == end else 1


def _after_space(source: str, start: int, end: int) -> int:
    """The first offset from ``start`` that is not white space, or ``end``."""
    space = _SPACE.match(source, start, end)
    return space.end() if space else start


class _Paths:
    """What the entry points reach, seen from one kind of check.

    Attributes:
        other_sinks: Function index -> source and line of the first check of the
            other kind that the function holds.
        reaches_other: Function index -> source and line of a check of the other
            kind that the function holds or reaches through calls.
        from_entries: Function index -> an entry point that reaches it.
        from_entries_without_other: The same, counting only the entry points
            that reach no check of the other kind.
    """

    def __init__(self, reach: _Reach, entries: list[int], other_sinks: dict[int, _Sink]) -> None:
        self.other_sinks = other_sinks
        self.reaches_other = reach.backward(other_sinks)
        self.from_entries = reach.forward(entries)
        self.from_entries_without_other = reach.forward(
            index for index in entries if index not in self.reaches_other
        )


def _line_starts(source: str) -> list[int]:
    """Offset at which each line of ``source`` starts."""
    starts = [0]
    position = source.find("\n")
    while position != -1:
        starts.append(position + 1)
        position = source.find("\n", position + 1)
    return starts


def _line_span(source: str, line_starts: list[int], line_index: int) -> tuple[int, int]:
    """``(start, end)`` offsets of a line, without its line end. Empty past the last line."""
    if not 0 <= line_index < len(line_starts):
        return len(source), len(source)
    start = line_starts[line_index]
    end = line_starts[line_index + 1] - 1 if line_index + 1 < len(line_starts) else len(source)
    return start, max(start, end)


def _line_text(source: str, line_starts: list[int], line_index: int) -> str:
    start, end = _line_span(source, line_starts, line_index)
    return source[start:end]


__all__ = [
    "CALLEE_DECIDES",
    "CALLERS_UNKNOWN",
    "CONTRACT_ONLY",
    "KEY_ONLY",
    "KEY_OR_CONTRACT",
    "LABEL_KINDS",
    "NOT_APPLICABLE",
    "NOT_ASSESSED",
    "NOT_REACHED",
    "SUPPORT_VALUES",
    "SignerAnswer",
    "assess_signer_support",
    "assess_signer_support_in_set",
    "line_kind",
]
