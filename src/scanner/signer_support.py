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
   is matched by name only, inside this one file.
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
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from scanner.functions import (
    CONSTRUCTOR,
    FALLBACK,
    FILE_LEVEL,
    IDENTIFIER,
    LIBRARY,
    MODIFIER,
    RECEIVE,
    FunctionScope,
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
CALLEE_DECIDES = "CALLEE_DECIDES"
NOT_APPLICABLE = "NOT_APPLICABLE"
NOT_ASSESSED = "NOT_ASSESSED"

SUPPORT_VALUES: tuple[str, ...] = (
    KEY_ONLY,
    CONTRACT_ONLY,
    KEY_OR_CONTRACT,
    CALLERS_UNKNOWN,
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
_CALL = re.compile(rf"(?<![\w$])({IDENTIFIER})\s*\(")
_NAME = re.compile(rf"(?<![\w$]){IDENTIFIER}")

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
    line_starts = _line_starts(prepared_source)
    kinds = [
        line_kind(pattern, _line_text(prepared_source, line_starts, line_index))
        for line_index, pattern in findings
    ]
    if not any(kind in (KEY, CONTRACT) for kind in kinds):
        return [_direct_answer(kind) for kind in kinds]
    functions = find_functions(prepared_source)
    starts = [function.start for function in functions]
    owners: list[int | None] = []
    for (line_index, _pattern), kind in zip(findings, kinds, strict=True):
        owner = None
        if kind in (KEY, CONTRACT):
            start, end = _line_span(prepared_source, line_starts, line_index)
            owner = function_index_at_line(functions, starts, start, end)
        owners.append(owner)
    reach = _Reach(prepared_source, functions, starts)
    sinks = {kind: _first_lines(findings, kinds, owners, kind) for kind in (KEY, CONTRACT)}
    paths = {kind: _Paths(reach, functions, sinks[_other(kind)]) for kind in (KEY, CONTRACT)}
    answers: list[SignerAnswer] = []
    for kind, owner in zip(kinds, owners, strict=True):
        if kind not in (KEY, CONTRACT):
            answers.append(_direct_answer(kind))
        elif owner is None:
            answers.append(SignerAnswer(NOT_ASSESSED, _NO_FUNCTION_NOTE))
        else:
            answers.append(_path_answer(kind, owner, functions, paths[kind]))
    return answers


def _other(kind: str) -> str:
    return CONTRACT if kind == KEY else KEY


def _direct_answer(kind: str | None) -> SignerAnswer:
    """The answer for a finding that needs no look at the functions around it."""
    if kind is None or kind not in _DIRECT:
        return SignerAnswer(NOT_ASSESSED, _UNKNOWN_LABEL_NOTE)
    support, note = _DIRECT[kind]
    return SignerAnswer(support, note)


def _first_lines(
    findings: Sequence[tuple[int, str]],
    kinds: Sequence[str | None],
    owners: Sequence[int | None],
    wanted: str,
) -> dict[int, int]:
    """Function index -> 1-based line of its first finding of kind ``wanted``."""
    lines: dict[int, int] = {}
    for (line_index, _pattern), kind, owner in zip(findings, kinds, owners, strict=True):
        if kind == wanted and owner is not None:
            lines.setdefault(owner, line_index + 1)
    return lines


def _path_answer(
    kind: str, owner: int, functions: list[FunctionScope], paths: _Paths
) -> SignerAnswer:
    """The answer for a key recovery or an ERC-1271 check inside function ``owner``."""
    text = _KEY_TEXT if kind == KEY else _CONTRACT_TEXT
    other = _OTHER_CHECK[kind]
    scope = functions[owner]
    other_line = paths.reaches_other.get(owner)
    if other_line is not None:
        verb = "holds" if owner in paths.other_sinks else "reaches"
        return SignerAnswer(
            KEY_OR_CONTRACT,
            f"{text}. {_sentence_start(_describe(scope))} also {verb} {other} (line {other_line}).",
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
        return SignerAnswer(
            KEY_OR_CONTRACT,
            f"{text}. Every external or public function in this file that reaches this "
            f"line also reaches {other}.",
        )
    return SignerAnswer(
        CALLERS_UNKNOWN,
        f"{text} in {_describe(scope)}. No external or public function of a contract in "
        "this file reaches it, so what its callers accept is not known.",
    )


def _sentence_start(text: str) -> str:
    """``text`` with its first letter in upper case and the rest as it is."""
    return text[:1].upper() + text[1:]


def _describe(scope: FunctionScope) -> str:
    """A short name for a function, as used in a note."""
    if scope.kind == CONSTRUCTOR:
        return "the constructor"
    if scope.kind == RECEIVE:
        return "the receive function"
    if scope.kind == FALLBACK or not scope.name:
        return "the fallback function"
    name = scope.name
    if len(name) > MAX_NOTE_NAME_CHARS:
        name = name[:MAX_NOTE_NAME_CHARS] + "..."
    if scope.kind == MODIFIER:
        return f"modifier {name}"
    if scope.container == LIBRARY:
        return f"library function {name}"
    if scope.container == FILE_LEVEL:
        return f"file-level function {name}"
    return f"function {name}"


class _Reach:
    """Calls between the functions of one source, matched by name.

    A function calls a name when the name is followed by ``(`` in its body, or
    when its header names a modifier. Every function with that name counts as
    called, so an overload or a function of another contract in the file is
    included.
    """

    def __init__(self, source: str, functions: list[FunctionScope], starts: list[int]) -> None:
        self.named: dict[str, list[int]] = {}
        for index, function in enumerate(functions):
            if function.name:
                self.named.setdefault(function.name, []).append(index)
        modifiers = {
            function.name for function in functions if function.kind == MODIFIER and function.name
        }
        self.calls: list[set[str]] = [set() for _ in functions]
        for call in _CALL.finditer(source):
            name = call.group(1)
            if name not in self.named:
                continue
            index = bisect_right(starts, call.start()) - 1
            if (
                index >= 0
                and functions[index].body_start < call.start() < functions[index].body_end
            ):
                self.calls[index].add(name)
        if modifiers:
            for index, function in enumerate(functions):
                if function.kind == MODIFIER:
                    continue
                for name in _NAME.finditer(source, function.header_start, function.body_start):
                    if name.group() in modifiers:
                        self.calls[index].add(name.group())
        self.callers: dict[str, list[int]] = {}
        for index, names in enumerate(self.calls):
            for name in names:
                self.callers.setdefault(name, []).append(index)
        self._functions = functions

    def forward(self, seeds: Iterable[int]) -> dict[int, int]:
        """Function index -> the seed it is reached from, for every function reached.

        Seeds are taken in the order given, so the seed recorded for a function
        is the earliest one that reaches it in the fewest calls.
        """
        return self._walk(seeds, self._called_by)

    def backward(self, seeds: dict[int, int]) -> dict[int, int]:
        """Function index -> the value of a seed it reaches, for each function that reaches one."""
        origins = self._walk(seeds, self._callers_of)
        return {index: seeds[origin] for index, origin in origins.items()}

    def _called_by(self, index: int, seen_names: set[str]) -> Iterable[int]:
        for name in sorted(self.calls[index]):
            if name not in seen_names:
                seen_names.add(name)
                yield from self.named.get(name, ())

    def _callers_of(self, index: int, seen_names: set[str]) -> Iterable[int]:
        name = self._functions[index].name
        if name and name not in seen_names:
            seen_names.add(name)
            yield from self.callers.get(name, ())

    @staticmethod
    def _walk(
        seeds: Iterable[int], step: Callable[[int, set[str]], Iterable[int]]
    ) -> dict[int, int]:
        origin: dict[int, int] = {}
        queue: list[int] = []
        for seed in seeds:
            if seed not in origin:
                origin[seed] = seed
                queue.append(seed)
        seen_names: set[str] = set()
        position = 0
        while position < len(queue):
            index = queue[position]
            position += 1
            for neighbour in step(index, seen_names):
                if neighbour not in origin:
                    origin[neighbour] = origin[index]
                    queue.append(neighbour)
        return origin


class _Paths:
    """What the entry points of a file reach, seen from one kind of check.

    Attributes:
        other_sinks: Function index -> line of the first check of the other kind
            that the function holds.
        reaches_other: Function index -> line of a check of the other kind that
            the function holds or reaches through calls.
        from_entries: Function index -> an entry point that reaches it.
        from_entries_without_other: The same, counting only the entry points
            that reach no check of the other kind.
    """

    def __init__(
        self, reach: _Reach, functions: list[FunctionScope], other_sinks: dict[int, int]
    ) -> None:
        entries = [index for index, function in enumerate(functions) if function.is_entry]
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
    "SUPPORT_VALUES",
    "SignerAnswer",
    "assess_signer_support",
    "line_kind",
]
