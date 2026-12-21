"""Compare the scanner's verdicts with labels another project wrote by reading contracts.

The ``ethereum/pq-chain-analysis`` project publishes a list of mainnet contracts,
each read from its source or its bytecode and labelled with how it checks an ECDSA
signature (``ecdsa_order``). Nobody who wrote those labels had seen this scanner.

* ``read_their_csv`` reads their file as untrusted input and keeps the labels.
* ``draw_split`` divides the addresses in two with a seed, label by label. The
  held half is for a later measurement: it is not scanned and not compared until
  it is unsealed. Addresses whose label and verdict were both seen before the
  split go to the open half and are named.
* ``scan_addresses`` scans a half from Sourcify with ``deployed.survey``.
* ``outcome`` says whether a verdict agrees with a label, by a rule fixed before
  any address of the split was scanned. ``agrees_strictly`` is a narrower rule.
* ``order_outcome`` says whether the order of the two checks agrees with a label
  that names one, by a rule fixed before the held half was scanned.

A difference is a question to read into. Their labels are written by agents, and
they describe what a contract was seen to do on chain, while a verdict describes
every check its source reaches.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import random
import re
import sys
import time
import unicodedata
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import Field, ValidationError, field_validator, model_validator

from deployed.selection import SelectionEntry
from deployed.sourcify import Reply, RequestFailedError, http_get
from deployed.survey import (
    ACCEPTING,
    KeyOnlyScope,
    Status,
    SurveyedContract,
    SurveyRecord,
    UnscannedImplementation,
    Verdict,
    key_only_scope,
    survey_address,
)
from schemas.audit_schema import SignerOrder, StrictAuditModel

CURATED_DIR = Path(__file__).resolve().parent / "curated"
LABELS_PATH = CURATED_DIR / "their_labels.json"
SPLIT_PATH = CURATED_DIR / "split.json"
OPEN_RESULTS_PATH = CURATED_DIR / "open_results.json"
HELD_RESULTS_PATH = CURATED_DIR / "held_results.json"
FIRST_OPEN_RESULTS_PATH = CURATED_DIR / "first_scan" / "open_results.json"
"""The first scan of the open half, kept as it was written."""
SECOND_OPEN_RESULTS_PATH = CURATED_DIR / "second_scan" / "open_results.json"
"""The scan made after the scanner learned to say that a contract forwards its calls
(#173), kept as it was written."""
THIRD_OPEN_RESULTS_PATH = CURATED_DIR / "third_scan" / "open_results.json"
"""The scan made after the scanner learned to read a function encoded through an interface
written around an address (#177) and to tell ``ecrecover`` used for arithmetic on a curve
point (#179), kept as it was written. ``OPEN_RESULTS_PATH`` is the fourth scan, made after
an equation checked with ``ecrecover`` was answered as a key check again (#183) and a line
that accepts a key holder or a contract signer said which check it tries first (#185)."""

SEED = 171
"""The seed of the split: the number of the issue that asked for it."""

CHAIN_ID = 1
"""Ethereum mainnet, the chain their list is for."""

THEIR_REPOSITORY = "https://github.com/ethereum/pq-chain-analysis"
THEIR_PATH = "studies/top-callers-classification/results/curated_contracts.csv"
THEIR_LICENCE = "CC0-1.0"

MAX_CSV_BYTES = 4 * 1024 * 1024
"""Largest file of theirs that is read."""

MAX_LABELS = 5000
"""Most labels kept."""

MAX_NAME_CHARS = 120
"""Most characters kept of a name they gave a protocol or a contract."""

MAX_FILE_BYTES = 64 * 1024 * 1024
"""Largest file of this module's own that is read back."""

ROUNDS = 3
"""How many times an address is asked for again when a request got no answer."""

COLUMNS = (
    "address",
    "protocol",
    "contract_name",
    "is_account",
    "function",
    "reliance",
    "ecdsa_order",
    "confidence",
)
"""The columns of their file that are read. The others are not kept."""

_ADDRESS = re.compile(r"0x[0-9a-f]{40}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FUNCTION = re.compile(r"[a-z0-9_]{1,64}")


class CuratedError(Exception):
    """Raised when their file, the split or a run cannot be used."""


class EcdsaOrder(StrEnum):
    """Their label for how a contract checks an ECDSA signature.

    * ``ECRECOVER_ONLY``: the signature is accepted through ``ecrecover`` alone.
    * ``SIGNER_SELECTS_SCHEME``: the signer chooses between ECDSA and another way,
      ERC-1271 among them.
    * ``ECRECOVER_FIRST_THEN_1271``: ``ecrecover`` is tried, then ERC-1271.
    * ``CODE_CHECK_FIRST``: an account with code is asked through ERC-1271, and
      only an account without code goes to ``ecrecover``.
    * ``NOT_APPLICABLE``: the contract is on their list for another reason, such
      as a proof or a signature on another curve.
    """

    ECRECOVER_ONLY = "ecrecover_only"
    SIGNER_SELECTS_SCHEME = "signer_selects_scheme"
    ECRECOVER_FIRST_THEN_1271 = "ecrecover_first_then_1271"
    CODE_CHECK_FIRST = "code_check_first"
    NOT_APPLICABLE = "n/a"


ALTERNATIVE = frozenset(
    {
        EcdsaOrder.SIGNER_SELECTS_SCHEME,
        EcdsaOrder.ECRECOVER_FIRST_THEN_1271,
        EcdsaOrder.CODE_CHECK_FIRST,
    }
)
"""Their labels that say a contract signer has a way to pass."""

THEIR_ORDER: dict[EcdsaOrder, SignerOrder] = {
    EcdsaOrder.ECRECOVER_FIRST_THEN_1271: SignerOrder.KEY_FIRST,
    EcdsaOrder.CODE_CHECK_FIRST: SignerOrder.CODE_FIRST,
}
"""Their labels that name which of the two checks comes first, and the order each names."""


class Reliance(StrEnum):
    """Their label for how much the contract depends on the scheme."""

    SOLE = "sole"
    KEY_ROTATION_ONLY = "key_rotation_only"
    CONFIGURABLE_VERIFIER = "configurable_verifier"
    ALTERNATIVE_EXISTS = "alternative_exists"


class Confidence(StrEnum):
    """How sure they say they are of a row."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Half(StrEnum):
    """One of the two halves of the split."""

    OPEN = "open"
    HELD = "held"


def _is_plain(text: str) -> bool:
    return not any(unicodedata.category(character).startswith("C") for character in text)


def plain_name(text: str) -> str:
    """A name of theirs as it is kept: one line, no control characters, capped.

    Their names are free text. A character that is not plain becomes ``?``, runs of
    white space become one space, and the result is cut at ``MAX_NAME_CHARS``.
    """
    shown = "".join(
        character if not unicodedata.category(character).startswith("C") else "?"
        for character in " ".join(text.split())
    )
    return shown[:MAX_NAME_CHARS].strip() or "?"


def _check_address(value: str) -> str:
    if _ADDRESS.fullmatch(value) is None:
        raise ValueError("address must be 0x and 40 lowercase hexadecimal characters")
    return value


def _check_addresses(values: list[str]) -> list[str]:
    for value in values:
        _check_address(value)
    if values != sorted(set(values)):
        raise ValueError("addresses must be in order, each listed once")
    return values


class TheirLabel(StrictAuditModel):
    """One row of their list, as far as it is kept.

    Attributes:
        address: The contract's address, in lowercase.
        protocol: Their name for the protocol.
        contract_name: Their name for the contract.
        is_account: Whether they class it as a wallet and not an application.
        function: Their word for what the signature is used for.
        reliance: How much the contract depends on the scheme.
        ecdsa_order: How the contract checks an ECDSA signature.
        confidence: How sure they say they are.
    """

    address: str
    protocol: str = Field(..., min_length=1, max_length=MAX_NAME_CHARS)
    contract_name: str = Field(..., min_length=1, max_length=MAX_NAME_CHARS)
    is_account: bool
    function: str
    reliance: Reliance
    ecdsa_order: EcdsaOrder
    confidence: Confidence

    _address_is_lowercase_hex = field_validator("address")(_check_address)

    @field_validator("protocol", "contract_name")
    @classmethod
    def _name_is_plain(cls, value: str) -> str:
        if not _is_plain(value) or value != " ".join(value.split()):
            raise ValueError("a name must be one line of plain text")
        return value

    @field_validator("function")
    @classmethod
    def _function_is_a_word(cls, value: str) -> str:
        if _FUNCTION.fullmatch(value) is None:
            raise ValueError("function must be lowercase letters, digits and underscores")
        return value


class TheirLabels(StrictAuditModel):
    """Their labels, and where they were read from.

    Attributes:
        repository: Their repository.
        commit: The commit their file was read at.
        path: The file's path in that repository.
        sha256: The SHA-256 of the file as it was read.
        licence: The licence they publish it under.
        labels: The labels, in order of address.
    """

    repository: str = Field(..., min_length=1, max_length=200)
    commit: str
    path: str = Field(..., min_length=1, max_length=200)
    sha256: str
    licence: str = Field(..., min_length=1, max_length=40)
    labels: list[TheirLabel] = Field(..., min_length=1, max_length=MAX_LABELS)

    @field_validator("commit")
    @classmethod
    def _commit_is_a_full_hash(cls, value: str) -> str:
        if _COMMIT.fullmatch(value) is None:
            raise ValueError("commit must be 40 lowercase hexadecimal characters")
        return value

    @field_validator("sha256")
    @classmethod
    def _digest_is_sha256(cls, value: str) -> str:
        if _DIGEST.fullmatch(value) is None:
            raise ValueError("sha256 must be 64 lowercase hexadecimal characters")
        return value

    @field_validator("repository", "path", "licence")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if not _is_plain(value):
            raise ValueError("text must be plain")
        return value

    @model_validator(mode="after")
    def _labels_are_in_order(self) -> TheirLabels:
        addresses = [label.address for label in self.labels]
        if addresses != sorted(set(addresses)):
            raise ValueError("labels must be in order of address, each address once")
        return self


def _their_row(number: int, row: dict[str, str | None]) -> TheirLabel:
    cells = {column: (row.get(column) or "").strip() for column in COLUMNS}
    if cells["is_account"] not in ("True", "False"):
        raise CuratedError(f"row {number}: is_account is not True or False")
    try:
        return TheirLabel(
            address=cells["address"].lower(),
            protocol=plain_name(cells["protocol"]),
            contract_name=plain_name(cells["contract_name"]),
            is_account=cells["is_account"] == "True",
            function=cells["function"],
            reliance=Reliance(cells["reliance"]),
            ecdsa_order=EcdsaOrder(cells["ecdsa_order"]),
            confidence=Confidence(cells["confidence"]),
        )
    except ValidationError as exc:
        fields = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
        raise CuratedError(f"row {number}: not a label ({', '.join(fields)})") from exc
    except ValueError as exc:
        raise CuratedError(f"row {number}: a label is not one of the known values") from exc


def read_their_csv(data: bytes) -> list[TheirLabel]:
    """Read their file and return its labels in order of address.

    The file is untrusted. Only the columns of ``COLUMNS`` are read, a value that
    is not one of the known ones stops the reading, and no message repeats text
    from the file.

    Raises:
        CuratedError: The file is too large, is not UTF-8 or CSV, lacks a column,
            holds too many rows, a row that is not a label, or an address twice.
    """
    if len(data) > MAX_CSV_BYTES:
        raise CuratedError(f"their file is larger than {MAX_CSV_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CuratedError("their file is not UTF-8") from exc
    reader = csv.DictReader(io.StringIO(text, newline=""))
    try:
        missing = [column for column in COLUMNS if column not in (reader.fieldnames or [])]
        if missing:
            raise CuratedError(f"their file lacks the column {missing[0]}")
        labels: list[TheirLabel] = []
        for number, row in enumerate(reader, start=1):
            if number > MAX_LABELS:
                raise CuratedError(f"their file holds more than {MAX_LABELS} rows")
            labels.append(_their_row(number, row))
    except csv.Error as exc:
        raise CuratedError("their file is not CSV") from exc
    if not labels:
        raise CuratedError("their file holds no rows")
    addresses = [label.address for label in labels]
    if len(set(addresses)) != len(addresses):
        raise CuratedError("their file lists an address twice")
    return sorted(labels, key=lambda label: label.address)


def import_labels(data: bytes, commit: str) -> TheirLabels:
    """Their labels from the bytes of their file as read at ``commit``.

    Raises:
        CuratedError: The file cannot be used (``read_their_csv``) or the commit
            is not a full hash.
    """
    labels = read_their_csv(data)
    try:
        return TheirLabels(
            repository=THEIR_REPOSITORY,
            commit=commit,
            path=THEIR_PATH,
            sha256=hashlib.sha256(data).hexdigest(),
            licence=THEIR_LICENCE,
            labels=labels,
        )
    except ValidationError as exc:
        raise CuratedError("the commit must be 40 lowercase hexadecimal characters") from exc


class Split(StrictAuditModel):
    """The two halves of their addresses.

    Attributes:
        seed: The seed the halves were drawn with.
        labels_sha256: The SHA-256 of their file the addresses come from.
        seen_before: Addresses whose label and verdict had both been seen before
            the split was drawn. They are in the open half.
        open: The half that is scanned and compared now.
        held: The half kept for a later measurement.
    """

    seed: int = Field(..., ge=0)
    labels_sha256: str
    seen_before: list[str]
    open: list[str] = Field(..., min_length=1, max_length=MAX_LABELS)
    held: list[str] = Field(..., max_length=MAX_LABELS)

    _lists_are_addresses = field_validator("seen_before", "open", "held")(_check_addresses)

    @field_validator("labels_sha256")
    @classmethod
    def _digest_is_sha256(cls, value: str) -> str:
        if _DIGEST.fullmatch(value) is None:
            raise ValueError("labels_sha256 must be 64 lowercase hexadecimal characters")
        return value

    @model_validator(mode="after")
    def _halves_do_not_meet(self) -> Split:
        if set(self.open) & set(self.held):
            raise ValueError("an address is in both halves")
        if not set(self.seen_before) <= set(self.open):
            raise ValueError("an address seen before must be in the open half")
        return self

    def half(self, half: Half) -> list[str]:
        """The addresses of one half."""
        return self.open if half == Half.OPEN else self.held


def draw_split(labels: TheirLabels, seen_before: Collection[str], seed: int = SEED) -> Split:
    """Divide their addresses in two, label by label, with ``seed``.

    For each ``ecdsa_order`` the addresses not seen before are put in order,
    shuffled with the seed and the label's name, and the first half of them,
    rounded down, is held. Every other address is open.

    Raises:
        CuratedError: An address said to have been seen is not on their list.
    """
    known = {label.address for label in labels.labels}
    seen = set(seen_before)
    if not seen <= known:
        raise CuratedError("an address seen before is not on their list")
    held: set[str] = set()
    for order in EcdsaOrder:
        group = sorted(
            label.address
            for label in labels.labels
            if label.ecdsa_order == order and label.address not in seen
        )
        random.Random(f"{seed}:{order.value}").shuffle(group)
        held.update(group[: len(group) // 2])
    return Split(
        seed=seed,
        labels_sha256=labels.sha256,
        seen_before=sorted(seen),
        open=sorted(known - held),
        held=sorted(held),
    )


class CuratedRecord(StrictAuditModel):
    """What the scanner found at one of their addresses.

    The fields are those of a survey record (``deployed.survey.SurveyRecord``),
    without the rank and the count a survey's selection gives.

    Attributes:
        address: The address, in lowercase.
        status: Whether the contract at the address could be scanned.
        verdict: What its answers add up to.
        contracts: The contract at the address, then each implementation scanned.
        unscanned: Each implementation that could not be scanned.
    """

    address: str
    status: Status
    verdict: Verdict
    contracts: list[SurveyedContract] = Field(default_factory=list)
    unscanned: list[UnscannedImplementation] = Field(default_factory=list)

    _address_is_lowercase_hex = field_validator("address")(_check_address)

    @model_validator(mode="after")
    def _is_what_a_survey_holds(self) -> CuratedRecord:
        try:
            SurveyRecord(
                rank=1,
                address=self.address,
                transactions=1,
                status=self.status,
                verdict=self.verdict,
                contracts=self.contracts,
                unscanned=self.unscanned,
            )
        except ValidationError as exc:
            reasons = "; ".join(sorted({str(error["msg"]) for error in exc.errors()}))
            raise ValueError(f"not a record a survey would hold: {reasons}") from exc
        return self

    @property
    def scope(self) -> KeyOnlyScope | None:
        """The scope of its key-only path, if it has one."""
        return key_only_scope(self.contracts, self.unscanned)

    @property
    def accepts_a_contract(self) -> bool:
        """Whether a reached check accepts a contract signer."""
        return any(
            sink.signer_support in ACCEPTING
            for contract in self.contracts
            for sink in contract.sinks
        )

    @property
    def orders(self) -> frozenset[SignerOrder]:
        """Each order that was read on a line of the address: none, one or both."""
        return frozenset(
            sink.order
            for contract in self.contracts
            for sink in contract.sinks
            if sink.order != SignerOrder.NOT_READ
        )

    @property
    def name(self) -> str:
        """The name of the contract at the address, or a dash when it was not scanned."""
        return self.contracts[0].name if self.contracts else "-"


class CuratedRun(StrictAuditModel):
    """The scan of one half.

    Attributes:
        half: Which half was scanned.
        labels_sha256: The SHA-256 of their file the half was drawn from.
        records: One record per address of the half, in order of address.
    """

    half: Half
    labels_sha256: str
    records: list[CuratedRecord] = Field(..., min_length=1, max_length=MAX_LABELS)

    @field_validator("labels_sha256")
    @classmethod
    def _digest_is_sha256(cls, value: str) -> str:
        if _DIGEST.fullmatch(value) is None:
            raise ValueError("labels_sha256 must be 64 lowercase hexadecimal characters")
        return value

    @model_validator(mode="after")
    def _records_are_in_order(self) -> CuratedRun:
        addresses = [record.address for record in self.records]
        if addresses != sorted(set(addresses)):
            raise ValueError("records must be in order of address, each address once")
        return self


def scan_addresses(
    addresses: Sequence[str],
    *,
    get: Callable[[str], Reply] = http_get,
    pause_seconds: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] | None = None,
) -> list[CuratedRecord]:
    """Fetch and scan each address from Sourcify, in the order given.

    Args:
        addresses: The addresses to scan.
        get: Performs each request. Tests pass a function that makes no network call.
        pause_seconds: Time to wait between two addresses, and before an address
            is asked for again.
        sleep: Waits. Tests pass a function that does not.
        progress: Told, in a few words, what was found at each address.

    Raises:
        CuratedError: ``pause_seconds`` is outside its limits.
        RequestFailedError: An address got no answer in ``ROUNDS`` rounds. No
            partial result is returned.
    """
    if isinstance(pause_seconds, bool) or not 0 <= pause_seconds <= 60:
        raise CuratedError("pause_seconds must be between 0 and 60")
    records: list[CuratedRecord] = []
    for position, address in enumerate(addresses, start=1):
        if records and pause_seconds:
            sleep(pause_seconds)
        found = _scan_one(address, get=get, pause_seconds=pause_seconds, sleep=sleep)
        records.append(found)
        if progress is not None:
            progress(f"{position} of {len(addresses)}: {found.verdict.value}")
    return records


def _scan_one(
    address: str,
    *,
    get: Callable[[str], Reply],
    pause_seconds: float,
    sleep: Callable[[float], None],
) -> CuratedRecord:
    entry = SelectionEntry(rank=1, address=address, transactions=1)
    failure = RequestFailedError("the address was not asked for")
    for round_number in range(ROUNDS):
        if round_number and pause_seconds:
            sleep(pause_seconds)
        try:
            record = survey_address(entry, CHAIN_ID, get=get)
        except RequestFailedError as exc:
            failure = exc
            continue
        return CuratedRecord(
            address=record.address,
            status=record.status,
            verdict=record.verdict,
            contracts=record.contracts,
            unscanned=record.unscanned,
        )
    raise failure


class Outcome(StrEnum):
    """How a verdict stands beside their label.

    * ``AGREES``: the verdict contains what their label claims.
    * ``DIFFERS``: it does not.
    * ``NOT_SETTLED``: the scanner's verdict is ``UNDETERMINED``, so it says nothing.
    * ``NOT_SCANNED``: the contract is not verified on Sourcify, or not usable.
    """

    AGREES = "AGREES"
    DIFFERS = "DIFFERS"
    NOT_SETTLED = "NOT_SETTLED"
    NOT_SCANNED = "NOT_SCANNED"


def outcome(label: TheirLabel, record: CuratedRecord) -> Outcome:
    """Whether the verdict contains what their label claims.

    * ``ecrecover_only`` claims a check that only a key holder passes: the verdict
      must be ``KEY_ONLY_PATH``.
    * The three labels of ``ALTERNATIVE`` claim that a contract signer has a way
      to pass: the verdict must be ``CONTRACT_SIGNERS_ACCEPTED``, or
      ``KEY_ONLY_PATH`` with a reached check that accepts a contract signer.
    * ``n/a`` claims no ECDSA check of a signature: the verdict must be
      ``NO_SIGNATURE_CHECK``.

    An ``UNDETERMINED`` verdict is ``NOT_SETTLED`` whatever the answers beneath it.
    """
    if record.verdict == Verdict.NOT_SCANNED:
        return Outcome.NOT_SCANNED
    if record.verdict == Verdict.UNDETERMINED:
        return Outcome.NOT_SETTLED
    if label.ecdsa_order == EcdsaOrder.ECRECOVER_ONLY:
        agrees = record.verdict == Verdict.KEY_ONLY_PATH
    elif label.ecdsa_order in ALTERNATIVE:
        agrees = record.verdict == Verdict.CONTRACT_SIGNERS_ACCEPTED or (
            record.verdict == Verdict.KEY_ONLY_PATH and record.accepts_a_contract
        )
    else:
        agrees = record.verdict == Verdict.NO_SIGNATURE_CHECK
    return Outcome.AGREES if agrees else Outcome.DIFFERS


def agrees_strictly(label: TheirLabel, record: CuratedRecord) -> bool:
    """Whether the verdict says what their label says and no more.

    Narrower than ``outcome`` in two places. ``ecrecover_only`` needs every
    reached check to be key-only (``EVERY_CHECK``). ``ecrecover_first_then_1271``
    and ``code_check_first`` need ``CONTRACT_SIGNERS_ACCEPTED``, so a key-only
    check beside the accepting one does not count.
    """
    if outcome(label, record) != Outcome.AGREES:
        return False
    if label.ecdsa_order == EcdsaOrder.ECRECOVER_ONLY:
        return record.scope == KeyOnlyScope.EVERY_CHECK
    if label.ecdsa_order in (EcdsaOrder.ECRECOVER_FIRST_THEN_1271, EcdsaOrder.CODE_CHECK_FIRST):
        return record.verdict == Verdict.CONTRACT_SIGNERS_ACCEPTED
    return True


class OrderOutcome(StrEnum):
    """How the orders read at an address stand beside a label that names an order.

    * ``AGREES``: their order is among the orders read.
    * ``DIFFERS``: an order was read, and theirs is not among them.
    * ``NOT_READ``: the verdict says something, and no line had an order read.
    * ``NOT_SETTLED``: the verdict is ``UNDETERMINED``.
    * ``NOT_SCANNED``: the contract is not verified on Sourcify, or not usable.
    """

    AGREES = "AGREES"
    DIFFERS = "DIFFERS"
    NOT_READ = "NOT_READ"
    NOT_SETTLED = "NOT_SETTLED"
    NOT_SCANNED = "NOT_SCANNED"


def order_outcome(label: TheirLabel, record: CuratedRecord) -> OrderOutcome | None:
    """Whether the orders read at the address contain the order their label names.

    ``ecrecover_first_then_1271`` names ``KEY_FIRST`` and ``code_check_first``
    names ``CODE_FIRST``. A contract can hold lines of both orders, so their
    order has only to be among those read. The verdict is not asked: a line
    has an order only when it accepts a key holder or a contract signer.

    Returns:
        ``None`` when their label names no order.
    """
    theirs = THEIR_ORDER.get(label.ecdsa_order)
    if theirs is None:
        return None
    if record.verdict == Verdict.NOT_SCANNED:
        return OrderOutcome.NOT_SCANNED
    if record.verdict == Verdict.UNDETERMINED:
        return OrderOutcome.NOT_SETTLED
    if not record.orders:
        return OrderOutcome.NOT_READ
    return OrderOutcome.AGREES if theirs in record.orders else OrderOutcome.DIFFERS


def order_agrees_strictly(label: TheirLabel, record: CuratedRecord) -> bool:
    """Whether the order their label names is the only one read at the address."""
    return order_outcome(label, record) == OrderOutcome.AGREES and len(record.orders) == 1


@dataclass(frozen=True)
class Row:
    """One address: their label, the scanner's record, and how they stand.

    ``order`` is ``None`` when their label names no order.
    """

    label: TheirLabel
    record: CuratedRecord
    outcome: Outcome
    strict: bool
    order: OrderOutcome | None = None
    order_strict: bool = False


@dataclass(frozen=True)
class Tally:
    """The count of each outcome among some rows."""

    rows: int
    agrees: int
    strictly: int
    differs: int
    not_settled: int
    not_scanned: int

    @property
    def answered(self) -> int:
        """Rows where the scanner gave a verdict that says something."""
        return self.agrees + self.differs


@dataclass(frozen=True)
class OrderTally:
    """The count of each order outcome among the rows whose label names an order."""

    rows: int
    agrees: int
    strictly: int
    differs: int
    not_read: int
    not_settled: int
    not_scanned: int

    @property
    def read(self) -> int:
        """Rows where an order was read."""
        return self.agrees + self.differs


def order_tally(rows: Sequence[Row]) -> OrderTally:
    """Count the order outcomes of ``rows``. A row whose label names no order is left out."""
    named = [row for row in rows if row.order is not None]
    counts = {kind: sum(row.order == kind for row in named) for kind in OrderOutcome}
    return OrderTally(
        rows=len(named),
        agrees=counts[OrderOutcome.AGREES],
        strictly=sum(row.order_strict for row in named),
        differs=counts[OrderOutcome.DIFFERS],
        not_read=counts[OrderOutcome.NOT_READ],
        not_settled=counts[OrderOutcome.NOT_SETTLED],
        not_scanned=counts[OrderOutcome.NOT_SCANNED],
    )


def tally(rows: Sequence[Row]) -> Tally:
    """Count the outcomes of ``rows``."""
    counts = {kind: sum(row.outcome == kind for row in rows) for kind in Outcome}
    return Tally(
        rows=len(rows),
        agrees=counts[Outcome.AGREES],
        strictly=sum(row.strict for row in rows),
        differs=counts[Outcome.DIFFERS],
        not_settled=counts[Outcome.NOT_SETTLED],
        not_scanned=counts[Outcome.NOT_SCANNED],
    )


def compare(labels: TheirLabels, split: Split, run: CuratedRun) -> list[Row]:
    """Set each record of ``run`` beside its label, in order of address.

    Raises:
        CuratedError: The split or the run is for another file of theirs, or the
            run does not hold exactly the addresses of its half.
    """
    if split.labels_sha256 != labels.sha256 or run.labels_sha256 != labels.sha256:
        raise CuratedError("the split or the run is not for these labels")
    if [record.address for record in run.records] != split.half(run.half):
        raise CuratedError("the run does not hold the addresses of its half")
    by_address = {label.address: label for label in labels.labels}
    if not set(split.open) | set(split.held) <= set(by_address):
        raise CuratedError("the split holds an address that has no label")
    return [
        Row(
            label=by_address[record.address],
            record=record,
            outcome=outcome(by_address[record.address], record),
            strict=agrees_strictly(by_address[record.address], record),
            order=order_outcome(by_address[record.address], record),
            order_strict=order_agrees_strictly(by_address[record.address], record),
        )
        for record in run.records
    ]


def unseen(rows: Sequence[Row], split: Split) -> list[Row]:
    """The rows whose label and verdict had not both been seen before the split."""
    seen = set(split.seen_before)
    return [row for row in rows if row.label.address not in seen]


def _line(name: str, counted: Tally) -> str:
    return (
        f"  {name:28} {counted.rows:>4} rows: {counted.agrees} of {counted.answered} agree "
        f"({counted.strictly} strictly), {counted.differs} differ, "
        f"{counted.not_settled} not settled, {counted.not_scanned} not scanned"
    )


def _ours(record: CuratedRecord) -> str:
    scope = f" ({record.scope.value})" if record.scope is not None else ""
    return f"{record.verdict.value}{scope}"


def _order_line(name: str, counted: OrderTally) -> str:
    return (
        f"  {name:28} {counted.rows:>4} rows: {counted.agrees} of {counted.read} agree "
        f"({counted.strictly} strictly), {counted.differs} differ, {counted.not_read} not read, "
        f"{counted.not_settled} not settled, {counted.not_scanned} not scanned"
    )


def _orders(record: CuratedRecord) -> str:
    return " and ".join(sorted(order.value for order in record.orders)) or "no order"


def format_orders(rows: Sequence[Row]) -> str:
    """The order of the two checks as text: counts by label, then each row not agreeing.

    Only a row whose verdict says something is listed: one that was not scanned
    or not settled is counted and not listed.
    """
    lines = ["The order of the two checks, for their labels that name one:"]
    for order in THEIR_ORDER:
        part = [row for row in rows if row.label.ecdsa_order == order]
        lines.append(_order_line(order.value, order_tally(part)))
    lines += ["", "Order not read, or not theirs:"]
    for row in rows:
        if row.order in (OrderOutcome.DIFFERS, OrderOutcome.NOT_READ):
            lines.append(
                f"  {row.label.address} {row.label.ecdsa_order.value} "
                f"({row.label.confidence.value}) | ours {_orders(row.record)} | "
                f"{row.record.name} | theirs: {row.label.protocol}"
            )
    return "\n".join(lines)


def format_comparison(rows: Sequence[Row]) -> str:
    """The comparison as text: counts by label and by confidence, then each difference."""
    lines = [_line("all", tally(rows)), "", "By their label:"]
    for order in EcdsaOrder:
        lines.append(_line(order.value, tally([r for r in rows if r.label.ecdsa_order == order])))
    lines += ["", "By their confidence:"]
    for confidence in Confidence:
        part = [row for row in rows if row.label.confidence == confidence]
        lines.append(_line(confidence.value, tally(part)))
    lines += ["", "Differences:"]
    for row in rows:
        if row.outcome == Outcome.DIFFERS:
            lines.append(
                f"  {row.label.address} {row.label.ecdsa_order.value} "
                f"({row.label.confidence.value}) | ours {_ours(row.record)} | "
                f"{row.record.name} | theirs: {row.label.protocol}"
            )
    return "\n".join(lines)


def _read(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise CuratedError(f"{path.name} cannot be read: {type(exc).__name__}") from exc
    if len(data) > MAX_FILE_BYTES:
        raise CuratedError(f"{path.name} is larger than {MAX_FILE_BYTES} bytes")
    return data


def load_labels(path: Path | None = None) -> TheirLabels:
    """Read the kept labels, from ``LABELS_PATH`` unless a path is given.

    Raises:
        CuratedError: The file cannot be read or is not a set of labels.
    """
    path = path or LABELS_PATH
    try:
        return TheirLabels.model_validate_json(_read(path))
    except ValidationError as exc:
        raise CuratedError(f"{path.name} is not a set of labels") from exc


def load_split(path: Path | None = None) -> Split:
    """Read the split, from ``SPLIT_PATH`` unless a path is given.

    Raises:
        CuratedError: The file cannot be read or is not a split.
    """
    path = path or SPLIT_PATH
    try:
        return Split.model_validate_json(_read(path))
    except ValidationError as exc:
        raise CuratedError(f"{path.name} is not a split") from exc


def load_run(path: Path) -> CuratedRun:
    """Read the scan of one half.

    Raises:
        CuratedError: The file cannot be read or is not a run.
    """
    try:
        return CuratedRun.model_validate_json(_read(path))
    except ValidationError as exc:
        raise CuratedError(f"{path.name} is not a run") from exc


def results_path(half: Half) -> Path:
    """Where the scan of ``half`` is kept."""
    return OPEN_RESULTS_PATH if half == Half.OPEN else HELD_RESULTS_PATH


def _write(path: Path, model: StrictAuditModel) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(model.model_dump_json(indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise CuratedError(f"{path.name} not written: {type(exc).__name__}") from exc


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    labels = commands.add_parser("import", help="keep the labels of their file")
    labels.add_argument("--csv", required=True, help="their file, as downloaded")
    labels.add_argument("--commit", required=True, help="the commit it was read at")
    split = commands.add_parser("split", help="draw the two halves")
    split.add_argument("--seen", nargs="*", default=[], help="addresses already compared")
    for name, text in (("scan", "scan a half from Sourcify"), ("compare", "compare a half")):
        command = commands.add_parser(name, help=text)
        command.add_argument("--half", choices=[half.value for half in Half], default="open")
        command.add_argument(
            "--unseal-held",
            action="store_true",
            help="needed for the held half, which is kept for a later measurement",
        )
        if name == "scan":
            command.add_argument("--pause-seconds", type=float, default=0.0)
    return parser


def _run(args: argparse.Namespace, get: Callable[[str], Reply]) -> None:
    if args.command == "import":
        labels = import_labels(_read(Path(args.csv)), args.commit)
        _write(LABELS_PATH, labels)
        print(f"{len(labels.labels)} labels written to {LABELS_PATH.name}")
        return
    if args.command == "split":
        split = draw_split(load_labels(), args.seen)
        _write(SPLIT_PATH, split)
        print(f"{len(split.open)} open, {len(split.held)} held, seed {split.seed}")
        return
    half = Half(args.half)
    if half == Half.HELD and not args.unseal_held:
        raise CuratedError("the held half is kept for a later measurement: pass --unseal-held")
    labels, split = load_labels(), load_split()
    if args.command == "scan":
        records = scan_addresses(
            split.half(half),
            get=get,
            pause_seconds=args.pause_seconds,
            progress=lambda text: print(text, file=sys.stderr),
        )
        _write(
            results_path(half),
            CuratedRun(half=half, labels_sha256=labels.sha256, records=records),
        )
        print(f"{len(records)} addresses written to {results_path(half).name}")
        return
    rows = compare(labels, split, load_run(results_path(half)))
    print(f"The {half.value} half, against their labels at {labels.commit[:12]}:")
    print(format_comparison(rows))
    if half == Half.OPEN and split.seen_before:
        print()
        print("Leaving out the addresses compared before the split:")
        print(_line("not seen before", tally(unseen(rows, split))))
    print()
    print(format_orders(rows))


def main(argv: Sequence[str] | None = None, *, get: Callable[[str], Reply] = http_get) -> int:
    """Run a command. Returns the exit code.

    Args:
        argv: The arguments. The process's own when omitted.
        get: Performs each request. Tests pass a function that makes no network call.
    """
    args = _parser().parse_args(argv)
    try:
        _run(args, get)
    except (CuratedError, RequestFailedError) as exc:
        print(f"curated check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
