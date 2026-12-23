"""Survey a list of deployed contracts for the signers their signature checks accept.

Each address on a selection (see ``deployed.selection``) is fetched from Sourcify
and scanned (see ``deployed.audit``), a proxy's implementations included. What is
kept for each is what was found, never the source itself:

* whether it could be scanned;
* for each scanned contract, its name, how it was verified, a digest of its
  published sources, and each sink as source name, line, pattern and signer answer;
* a verdict for the address, worked out from those answers by ``verdict_of``.

For an address with a key-only path, ``key_only_scope`` says from the same
answers whether every check it reaches is key-only. That is worked out when
asked for and is not kept, so a survey written before it existed still loads.

A contract can hand the calls it does not recognise to other code with
``delegatecall`` without Sourcify naming an implementation for it. Each scanned
contract says whether it does (``forwards_calls``), and ``code_not_scanned``
says whether an address runs code the survey did not read. Such an address is
never given ``NO_SIGNATURE_CHECK`` or ``CONTRACT_SIGNERS_ACCEPTED``.

A source name can be a path on the machine of whoever verified the contract. Such
a name is shortened before it is kept (``public_source_name``), so a record never
carries a home directory or a user name.

A request that gets no answer stops the run: a partial survey is never returned.

Only the deterministic scanner runs. No model call is made here.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import time
import unicodedata
from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError, field_validator, model_validator

from deployed.audit import (
    NOT_USABLE,
    NOT_VERIFIED,
    DeployedScan,
    ScannedContract,
    forwards_to_unscanned_code,
    scan_deployed_contract,
)
from deployed.selection import Selection, SelectionEntry
from deployed.sourcify import (
    MAX_IMPLEMENTATIONS,
    DeployedSourceError,
    NotVerifiedError,
    Reply,
    RequestFailedError,
    http_get,
)
from scanner.limits import MAX_SOURCE_NAME_CHARS, MAX_UNTRUSTED_FINDINGS
from schemas.audit_schema import (
    MAX_SIGNER_NOTE_CHARS,
    SignerOrder,
    SignerSupport,
    StrictAuditModel,
)

MAX_PATTERN_CHARS = 256
"""Most characters kept of a sink's pattern."""

MAX_SELECTION_FILE_BYTES = 4 * 1024 * 1024
"""Largest selection file the command reads."""

KEPT_PATH_PARTS = 3
"""How many trailing parts are kept of a source name that is a path on a machine."""

ATTEMPTS = 3
"""Times one address is tried when a request gets no answer."""

_ADDRESS = re.compile(r"0x[0-9a-f]{40}")
_CONTRACT_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,255}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")
_HOME_PARTS = ("users", "home")
_SHORTENED = ".../"


class SurveyError(Exception):
    """Raised when a survey cannot be run or written."""


class Status(StrEnum):
    """Whether the contract at an address could be scanned."""

    SCANNED = "SCANNED"
    NOT_VERIFIED = "NOT_VERIFIED"
    NOT_USABLE = "NOT_USABLE"


class Verdict(StrEnum):
    """What the signer answers of one address add up to.

    * ``KEY_ONLY_PATH``: at least one check that only a key holder can satisfy,
      reached from the contract's own functions.
    * ``CONTRACT_SIGNERS_ACCEPTED``: signature checks are reached, and every one
      of them accepts a contract signer.
    * ``NO_SIGNATURE_CHECK``: no check of an account's signature is reached from
      the contract's functions.
    * ``UNDETERMINED``: the scanner could not find the functions of one of the
      contracts, so its answers are for single sources; or no key-only check was
      found and either an answer is one the scanner could not settle or code the
      address runs was not scanned (``code_not_scanned``).
    * ``NOT_SCANNED``: the contract is not verified, or its source is not usable.
    """

    KEY_ONLY_PATH = "KEY_ONLY_PATH"
    CONTRACT_SIGNERS_ACCEPTED = "CONTRACT_SIGNERS_ACCEPTED"
    NO_SIGNATURE_CHECK = "NO_SIGNATURE_CHECK"
    UNDETERMINED = "UNDETERMINED"
    NOT_SCANNED = "NOT_SCANNED"


ACCEPTING = frozenset({SignerSupport.CONTRACT_ONLY, SignerSupport.KEY_OR_CONTRACT})
"""Answers that say a contract signer is accepted."""

UNSETTLED = frozenset(
    {
        SignerSupport.CALLEE_DECIDES,
        SignerSupport.CALLERS_UNKNOWN,
        SignerSupport.NOT_ASSESSED,
        SignerSupport.CONTRACT_FIXED_LENGTH,
    }
)
"""Answers that leave open who can sign.

``CONTRACT_FIXED_LENGTH`` is among them: a contract signer is asked, but only with a
signature of 64 or 65 bytes, so the answer does not say that a contract signer on
another scheme is accepted, and it does not say that only a key holder is.
"""


ANSWERS_ADDED_LATER = (SignerSupport.CONTRACT_FIXED_LENGTH,)
"""Answers the scanner did not have when the first surveys were stored.

A stored summary that leaves one out is read as counting none of it, so a survey
stored before the answer existed still loads. Every other answer has to be listed.
"""


class KeyOnlyScope(StrEnum):
    """How much of an address's signature checking a key-only path covers.

    Only an address whose verdict is ``KEY_ONLY_PATH`` has one.

    * ``EVERY_CHECK``: every reached check of an account's signature is key-only.
      No answer accepts a contract signer, none is one the scanner could not
      settle, and all the code the address runs was scanned.
    * ``SOME_CHECKS``: a key-only check stands beside a reached check that accepts
      a contract signer or that the scanner could not settle, or beside code the
      address runs that was not scanned (``code_not_scanned``).

    Neither value says a contract account is shut out. A contract can have a
    route that checks no signature, which the scanner does not look for. And
    ``SOME_CHECKS`` does not say whether the two checks are for the same party.
    """

    EVERY_CHECK = "EVERY_CHECK"
    SOME_CHECKS = "SOME_CHECKS"


def _is_plain(text: str) -> bool:
    return not any(unicodedata.category(character).startswith("C") for character in text)


def _check_address(value: str) -> str:
    if _ADDRESS.fullmatch(value) is None:
        raise ValueError("address must be 0x and 40 lowercase hexadecimal characters")
    return value


def public_source_name(name: str) -> str:
    """A source name that is safe to publish.

    A name that is not a path on someone's machine is returned as it is. A name
    that starts at a root (``/``, ``\\``, ``~``, a drive letter, ``file:``), or
    that holds a ``Users`` or ``home`` directory (in any case) with a user's
    directory below it, loses everything up to and including the user's
    directory and then keeps at most its last ``KEPT_PATH_PARTS`` parts, after
    ``.../``. A leading ``~`` or ``~name`` is dropped. This shortens more than
    is strictly needed, on purpose. A user name in any other place of a path
    cannot be told from a directory name and is not looked for.
    """
    rooted = name.startswith(("/", "\\", "~", "file:")) or _DRIVE.match(name) is not None
    parts = [part for part in re.split(r"[\\/]+", name) if part]
    if parts and parts[0].startswith("~"):
        parts = parts[1:]
    below_home = None
    for index, part in enumerate(parts[:-2]):
        if part.lower() in _HOME_PARTS:
            below_home = index + 2
            break
    if below_home is None and not rooted:
        return name
    kept = parts if below_home is None else parts[below_home:]
    return _SHORTENED + "/".join(kept[-KEPT_PATH_PARTS:])


def sources_digest(sources: dict[str, str]) -> str:
    """A SHA-256 digest of a set of sources: every name and text, in name order.

    Each name and each text is preceded by its length in bytes, so no two sets
    share a digest by moving text between a name and a source.
    """
    digest = hashlib.sha256()
    for name in sorted(sources):
        for text in (name, sources[name]):
            data = text.encode("utf-8")
            digest.update(len(data).to_bytes(8, "big"))
            digest.update(data)
    return digest.hexdigest()


class SurveySink(StrictAuditModel):
    """One sink of a surveyed contract.

    Attributes:
        source: The name of the source it is in, shortened when it was a local path.
        line: Its line in that source, from 1.
        pattern: The pattern the scanner matched.
        signer_support: Which signers the check accepts.
        note: The scanner's sentence on how that answer was reached.
        order: Which check is tried first where the line accepts a key holder or
            a contract signer. ``NOT_READ`` in a record written before the
            scanner read it.
    """

    source: str = Field(..., min_length=1, max_length=MAX_SOURCE_NAME_CHARS + len(_SHORTENED))
    line: int = Field(..., ge=1)
    pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_CHARS)
    signer_support: SignerSupport
    note: str = Field(default="", max_length=MAX_SIGNER_NOTE_CHARS)
    order: SignerOrder = SignerOrder.NOT_READ

    @field_validator("source", "pattern", "note")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if not _is_plain(value):
            raise ValueError("text must hold no control or formatting character")
        return value


class SurveyedContract(StrictAuditModel):
    """One scanned contract: the one at a surveyed address, or one of its implementations.

    Attributes:
        address: Its address, in lowercase.
        role: Whether it is the surveyed address itself or an implementation.
        name: The name of the compiled contract.
        match: How Sourcify verified it.
        sources_published: How many sources Sourcify holds for it.
        sources_scanned: How many of them were scanned.
        sources_digest: The digest of the published sources (``sources_digest``).
        entry_points_found: ``False`` when the scanner could not find the
            contract's own functions, so each answer is for one source on its own.
        forwards_calls: ``True`` when a fallback function of the contract hands
            the calls it does not recognise to other code with ``delegatecall``.
            ``False`` in a survey written before this was looked for.
        sinks: What the scanner found.
    """

    address: str
    role: Literal["contract", "implementation"]
    name: str
    match: Literal["exact_match", "match"]
    sources_published: int = Field(..., ge=1)
    sources_scanned: int = Field(..., ge=1)
    sources_digest: str
    entry_points_found: bool
    forwards_calls: bool = False
    sinks: list[SurveySink] = Field(default_factory=list, max_length=MAX_UNTRUSTED_FINDINGS)

    _address_is_lowercase_hex = field_validator("address")(_check_address)

    @field_validator("name")
    @classmethod
    def _name_is_an_identifier(cls, value: str) -> str:
        if _CONTRACT_NAME.fullmatch(value) is None:
            raise ValueError("name must be a Solidity identifier")
        return value

    @field_validator("sources_digest")
    @classmethod
    def _digest_is_sha256(cls, value: str) -> str:
        if _DIGEST.fullmatch(value) is None:
            raise ValueError("sources_digest must be 64 lowercase hexadecimal characters")
        return value

    @model_validator(mode="after")
    def _scanned_sources_are_among_the_published(self) -> SurveyedContract:
        if self.sources_scanned > self.sources_published:
            raise ValueError("more sources scanned than published")
        return self


class UnscannedImplementation(StrictAuditModel):
    """An implementation of a surveyed proxy that could not be scanned.

    Attributes:
        address: Its address, in lowercase.
        status: Why it was not scanned.
    """

    address: str
    status: Status

    _address_is_lowercase_hex = field_validator("address")(_check_address)

    @field_validator("status")
    @classmethod
    def _status_says_why_not(cls, value: Status) -> Status:
        if value == Status.SCANNED:
            raise ValueError("an implementation that was not scanned cannot be SCANNED")
        return value


def code_not_scanned(
    contracts: Sequence[SurveyedContract], unscanned: Sequence[UnscannedImplementation]
) -> bool:
    """Whether the address runs code that the survey did not read.

    True when an implementation Sourcify names was not scanned, and when a
    scanned contract hands calls to code that is not among the implementations
    (``deployed.audit.forwards_to_unscanned_code``): the contract at the address
    forwards and no implementation was named, or an implementation forwards.
    """
    return bool(unscanned) or forwards_to_unscanned_code(
        [(contract.role, contract.forwards_calls) for contract in contracts], len(unscanned)
    )


def verdict_of(
    contracts: Sequence[SurveyedContract], unscanned: Sequence[UnscannedImplementation]
) -> Verdict:
    """The verdict for one address, from every answer of its scanned contracts.

    See ``Verdict`` for what each value means. An address with no scanned
    contract is ``NOT_SCANNED``.
    """
    if not contracts:
        return Verdict.NOT_SCANNED
    if not all(contract.entry_points_found for contract in contracts):
        return Verdict.UNDETERMINED
    answers = {sink.signer_support for contract in contracts for sink in contract.sinks}
    if SignerSupport.KEY_ONLY in answers:
        return Verdict.KEY_ONLY_PATH
    if code_not_scanned(contracts, unscanned) or answers & UNSETTLED:
        return Verdict.UNDETERMINED
    if answers & ACCEPTING:
        return Verdict.CONTRACT_SIGNERS_ACCEPTED
    return Verdict.NO_SIGNATURE_CHECK


def key_only_scope(
    contracts: Sequence[SurveyedContract], unscanned: Sequence[UnscannedImplementation]
) -> KeyOnlyScope | None:
    """The scope of a key-only path, or ``None`` when the verdict is another.

    It is worked out from the answers ``verdict_of`` reads, and from nothing else.
    """
    if verdict_of(contracts, unscanned) != Verdict.KEY_ONLY_PATH:
        return None
    answers = {sink.signer_support for contract in contracts for sink in contract.sinks}
    if code_not_scanned(contracts, unscanned) or answers & (ACCEPTING | UNSETTLED):
        return KeyOnlyScope.SOME_CHECKS
    return KeyOnlyScope.EVERY_CHECK


class SurveyRecord(StrictAuditModel):
    """What the survey found at one address.

    Attributes:
        rank: The address's place on the selection.
        address: The address, in lowercase.
        transactions: Its count on the selection.
        status: Whether the contract at the address could be scanned.
        verdict: What its answers add up to (``verdict_of``).
        contracts: The contract at the address, then each implementation scanned.
            Empty unless the status is ``SCANNED``.
        unscanned: Each implementation that could not be scanned.
    """

    rank: int = Field(..., ge=1)
    address: str
    transactions: int = Field(..., ge=1)
    status: Status
    verdict: Verdict
    contracts: list[SurveyedContract] = Field(
        default_factory=list, max_length=MAX_IMPLEMENTATIONS + 1
    )
    unscanned: list[UnscannedImplementation] = Field(
        default_factory=list, max_length=MAX_IMPLEMENTATIONS
    )

    _address_is_lowercase_hex = field_validator("address")(_check_address)

    @model_validator(mode="after")
    def _contracts_fit_the_status(self) -> SurveyRecord:
        if self.status != Status.SCANNED:
            if self.contracts or self.unscanned:
                raise ValueError("an address that was not scanned holds no contracts")
        else:
            if not self.contracts:
                raise ValueError("a scanned address holds its contract")
            first, *others = self.contracts
            if first.role != "contract" or first.address != self.address:
                raise ValueError("the first contract must be the one at the address")
            if any(other.role != "implementation" for other in others):
                raise ValueError("every contract after the first must be an implementation")
            listed = [item.address for item in self.contracts] + [
                item.address for item in self.unscanned
            ]
            if len(set(listed)) != len(listed):
                raise ValueError("a contract is listed twice")
        if self.verdict != verdict_of(self.contracts, self.unscanned):
            raise ValueError("verdict does not follow from the answers")
        return self

    @property
    def key_only_scope(self) -> KeyOnlyScope | None:
        """The scope of its key-only path (``key_only_scope``). Worked out, not stored."""
        return key_only_scope(self.contracts, self.unscanned)

    @property
    def code_not_scanned(self) -> bool:
        """Whether it runs code the survey did not read (``code_not_scanned``)."""
        return code_not_scanned(self.contracts, self.unscanned)


class SurveySummary(StrictAuditModel):
    """Counts over a whole survey.

    Attributes:
        addresses: How many addresses were surveyed.
        statuses: How many addresses have each status.
        verdicts: How many addresses have each verdict.
        sinks: How many sinks were found in all scanned contracts.
        signer_answers: How many sinks have each signer answer.
    """

    addresses: int = Field(..., ge=0)
    statuses: dict[Status, int]
    verdicts: dict[Verdict, int]
    sinks: int = Field(..., ge=0)
    signer_answers: dict[SignerSupport, int]

    @field_validator("signer_answers")
    @classmethod
    def _answers_added_later_count_zero(
        cls, value: dict[SignerSupport, int]
    ) -> dict[SignerSupport, int]:
        return {**value, **{answer: 0 for answer in ANSWERS_ADDED_LATER if answer not in value}}


def summarise(records: Sequence[SurveyRecord]) -> SurveySummary:
    """Count statuses, verdicts and signer answers. Every value is listed, zero included."""
    statuses = dict.fromkeys(Status, 0)
    verdicts = dict.fromkeys(Verdict, 0)
    answers = dict.fromkeys(SignerSupport, 0)
    for record in records:
        statuses[record.status] += 1
        verdicts[record.verdict] += 1
        for contract in record.contracts:
            for sink in contract.sinks:
                answers[sink.signer_support] += 1
    return SurveySummary(
        addresses=len(records),
        statuses=statuses,
        verdicts=verdicts,
        sinks=sum(answers.values()),
        signer_answers=answers,
    )


class Survey(StrictAuditModel):
    """A survey: the selection it was run on, what was found, and the counts.

    Attributes:
        selection: The selection.
        records: One record per entry of the selection, in the same order.
        summary: The counts over the records (``summarise``).
    """

    selection: Selection
    records: list[SurveyRecord]
    summary: SurveySummary

    @model_validator(mode="after")
    def _records_follow_the_selection(self) -> Survey:
        wanted = [(e.rank, e.address, e.transactions) for e in self.selection.entries]
        found = [(r.rank, r.address, r.transactions) for r in self.records]
        if wanted != found:
            raise ValueError("records must follow the entries of the selection")
        if self.summary != summarise(self.records):
            raise ValueError("summary does not follow from the records")
        return self


def _surveyed(item: ScannedContract) -> SurveyedContract:
    contract = item.contract
    return SurveyedContract(
        address=contract.address,
        role=item.role,
        name=contract.name,
        match=contract.match,
        sources_published=len(contract.sources),
        sources_scanned=item.sources_scanned,
        sources_digest=sources_digest(contract.sources),
        entry_points_found=item.entry_points_found,
        forwards_calls=item.forwards_calls,
        sinks=[
            SurveySink(
                source=public_source_name(str(sink["file_path"])),
                line=int(sink["line_number"]),
                pattern=str(sink["matched_pattern"])[:MAX_PATTERN_CHARS],
                signer_support=SignerSupport(str(sink["signer_support"])),
                note=str(sink["signer_note"]),
                order=SignerOrder(str(sink["signer_order"])),
            )
            for sink in item.sinks
        ],
    )


_UNSCANNED_STATUS: dict[str, Status] = {
    NOT_VERIFIED: Status.NOT_VERIFIED,
    NOT_USABLE: Status.NOT_USABLE,
}


def record_of(entry: SelectionEntry, scan: DeployedScan | Status) -> SurveyRecord:
    """The record for one entry, from its scan or from the reason there is none."""
    if isinstance(scan, Status):
        contracts: list[SurveyedContract] = []
        unscanned: list[UnscannedImplementation] = []
        status = scan
    else:
        contracts = [_surveyed(item) for item in scan.scanned]
        unscanned = [
            UnscannedImplementation(address=address, status=_UNSCANNED_STATUS[reason])
            for address, reason in scan.unavailable
        ]
        status = Status.SCANNED
    return SurveyRecord(
        rank=entry.rank,
        address=entry.address,
        transactions=entry.transactions,
        status=status,
        verdict=verdict_of(contracts, unscanned),
        contracts=contracts,
        unscanned=unscanned,
    )


def survey_address(
    entry: SelectionEntry, chain_id: int, *, get: Callable[[str], Reply] = http_get
) -> SurveyRecord:
    """Fetch and scan one address of a selection and return its record.

    Raises:
        RequestFailedError: A request got no answer after ``ATTEMPTS`` tries.
    """
    failure = RequestFailedError("the address was not asked for")
    for _attempt in range(ATTEMPTS):
        try:
            return record_of(
                entry, scan_deployed_contract(entry.address, chain_id=chain_id, get=get)
            )
        except NotVerifiedError:
            return record_of(entry, Status.NOT_VERIFIED)
        except RequestFailedError as exc:
            failure = exc
        except DeployedSourceError:
            return record_of(entry, Status.NOT_USABLE)
    raise failure


def run_survey(
    selection: Selection,
    *,
    get: Callable[[str], Reply] = http_get,
    pause_seconds: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] | None = None,
) -> Survey:
    """Scan every address of ``selection``, in order, and return the survey.

    Args:
        selection: The contracts to survey.
        get: Performs each request. Tests pass a function that makes no network call.
        pause_seconds: Time to wait between two addresses.
        sleep: Waits. Tests pass a function that does not.
        progress: Told, in a few words, what was found at each address.

    Raises:
        SurveyError: ``pause_seconds`` is outside its limits.
        RequestFailedError: A request got no answer. No partial survey is returned.
    """
    if isinstance(pause_seconds, bool) or not 0 <= pause_seconds <= 60:
        raise SurveyError("pause_seconds must be between 0 and 60")
    records: list[SurveyRecord] = []
    for entry in selection.entries:
        if records and pause_seconds:
            sleep(pause_seconds)
        record = survey_address(entry, selection.chain_id, get=get)
        records.append(record)
        if progress is not None:
            progress(f"{record.rank} of {len(selection.entries)}: {record.verdict.value}")
    return Survey(selection=selection, records=records, summary=summarise(records))


def read_selection(path: Path) -> Selection:
    """Read a selection file.

    Raises:
        SurveyError: The file cannot be read, is too large, or is not a selection.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SELECTION_FILE_BYTES + 1)
    except OSError as exc:
        raise SurveyError(f"the selection cannot be read: {type(exc).__name__}") from exc
    if len(data) > MAX_SELECTION_FILE_BYTES:
        raise SurveyError(f"the selection is larger than {MAX_SELECTION_FILE_BYTES} bytes")
    try:
        return Selection.model_validate_json(data)
    except ValidationError as exc:
        raise SurveyError(
            f"the file is not a selection: {exc.error_count()} problems found"
        ) from exc


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m deployed.survey",
        description=(
            "Scan every contract on a selection for the signers its signature checks "
            "accept. Fetches verified source from Sourcify. Makes no model call."
        ),
    )
    parser.add_argument("--selection", required=True, help="Selection file to survey")
    parser.add_argument("--out", required=True, help="File to write the survey to")
    parser.add_argument(
        "--pause-seconds",
        type=float,
        default=0.5,
        help="Wait between two addresses (default: 0.5)",
    )
    return parser


def main(argv: Sequence[str] | None = None, *, get: Callable[[str], Reply] = http_get) -> int:
    """Run a survey from the command line. Returns the exit code.

    Args:
        argv: The arguments. The process's own when omitted.
        get: Performs each request. Tests pass a function that makes no network call.
    """
    args = _parser().parse_args(argv)
    try:
        survey = run_survey(
            read_selection(Path(args.selection)),
            get=get,
            pause_seconds=args.pause_seconds,
            progress=lambda text: print(text, file=sys.stderr),
        )
    except (SurveyError, RequestFailedError) as exc:
        print(f"survey failed: {exc}", file=sys.stderr)
        return 1
    try:
        Path(args.out).write_text(survey.model_dump_json(indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"survey not written: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(f"{len(survey.records)} addresses written to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
