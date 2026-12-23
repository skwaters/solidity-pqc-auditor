#!/usr/bin/env python3
"""Write the curated comparison's figures and rows for the website's Comparison page.

The page reads ``website/data/comparison.json`` instead of holding numbers in
its HTML. This module builds that file from what is committed under
``evals/curated/``: the labels of ``ethereum/pq-chain-analysis``, the split,
every scan of the open half and the one scan of the held half. Everything here
is deterministic; there are no network or LLM calls.

The open rows are those of the current scan. The first scan is the measurement
of the open half, and the later ones were made with its differences known, so
the file keeps the figures of every scan. The held half was scanned once, after
the last of those changes, and its figures are kept apart from the open half's.

Names in the file come from their list and from a public registry, so they are
text from strangers. ``display_name`` cuts them and replaces every character
that is not printable before they are stored; the page then writes them as text.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, ValidationError, model_validator  # noqa: E402

from deployed.survey import KeyOnlyScope, Status, Verdict  # noqa: E402
from evals.curated_check import (  # noqa: E402
    FIRST_OPEN_RESULTS_PATH,
    HELD_RESULTS_PATH,
    OPEN_RESULTS_PATH,
    SECOND_OPEN_RESULTS_PATH,
    THEIR_ORDER,
    THIRD_OPEN_RESULTS_PATH,
    Confidence,
    CuratedRun,
    EcdsaOrder,
    Half,
    OrderOutcome,
    OrderTally,
    Outcome,
    Row,
    Split,
    Tally,
    TheirLabels,
    compare,
    load_labels,
    load_run,
    load_split,
    order_tally,
    tally,
    unseen,
)
from evals.website_survey import MAX_NAME_CHARS, display_name  # noqa: E402
from schemas.audit_schema import SignerOrder, StrictAuditModel  # noqa: E402

DEFAULT_OUTPUT = ROOT / "website" / "data" / "comparison.json"

SCAN_PATHS: tuple[Path, ...] = (
    FIRST_OPEN_RESULTS_PATH,
    SECOND_OPEN_RESULTS_PATH,
    THIRD_OPEN_RESULTS_PATH,
    OPEN_RESULTS_PATH,
)
"""Every scan of the open half, oldest first. The last is the current one."""

ROW_ORDER: tuple[Outcome, ...] = (
    Outcome.DIFFERS,
    Outcome.NOT_SETTLED,
    Outcome.AGREES,
    Outcome.NOT_SCANNED,
)
"""The order the page lists the addresses in: what there is to read comes first."""

_SHOWN_CHARS = MAX_NAME_CHARS + len("...")
_ADDRESS = r"^0x[0-9a-f]{40}\z"
_COMMIT = r"^[0-9a-f]{40}\z"


class WebsiteComparisonError(Exception):
    """Raised when the published comparison file is missing or invalid."""


class Source(StrictAuditModel):
    """Where their labels come from.

    Attributes:
        repository: The address of their repository.
        commit: The commit their file was read at.
        path: The path of their file in that repository.
        licence: The licence they publish it under.
        labels: How many contracts their file labels.
    """

    repository: str = Field(..., min_length=1, max_length=200)
    commit: str = Field(..., pattern=_COMMIT)
    path: str = Field(..., min_length=1, max_length=200)
    licence: str = Field(..., min_length=1, max_length=40)
    labels: int = Field(..., ge=1)


class SplitFacts(StrictAuditModel):
    """The two halves of their list.

    Attributes:
        seed: The seed the halves were drawn with.
        open: How many addresses are in the open half.
        held: How many are in the held half.
        seen_before: How many open addresses had been compared before the split.
    """

    seed: int = Field(..., ge=0)
    open: int = Field(..., ge=1)
    held: int = Field(..., ge=0)
    seen_before: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _seen_addresses_are_open(self) -> SplitFacts:
        if self.seen_before > self.open:
            raise ValueError("more addresses were seen before than the open half holds")
        return self


class Counts(StrictAuditModel):
    """How some rows stand beside their labels.

    Attributes:
        rows: How many rows are counted.
        settled: Rows where the scanner gave a verdict that says something.
        agrees: Settled rows whose verdict agrees with their label.
        strictly: Rows that agree by the narrower rule.
        differs: Settled rows whose verdict does not agree.
        not_settled: Rows whose verdict is ``UNDETERMINED``.
        not_scanned: Rows with no source the scanner could use.
    """

    rows: int = Field(..., ge=0)
    settled: int = Field(..., ge=0)
    agrees: int = Field(..., ge=0)
    strictly: int = Field(..., ge=0)
    differs: int = Field(..., ge=0)
    not_settled: int = Field(..., ge=0)
    not_scanned: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _counts_add_up(self) -> Counts:
        if self.settled != self.agrees + self.differs:
            raise ValueError("settled must be the rows that agree and the rows that differ")
        if self.rows != self.settled + self.not_settled + self.not_scanned:
            raise ValueError("rows must be the settled, the not settled and the not scanned")
        if self.strictly > self.agrees:
            raise ValueError("more rows agree strictly than agree")
        return self


class ScanCounts(Counts):
    """The counts of one scan of the open half. ``scan`` is its number, from 1."""

    scan: int = Field(..., ge=1)


class LabelCounts(Counts):
    """The counts of the rows that have one of their labels."""

    label: EcdsaOrder


class ConfidenceCounts(Counts):
    """The counts of the rows they rate with one confidence."""

    confidence: Confidence


class OrderCounts(StrictAuditModel):
    """How the order of the two checks stands beside their labels that name one.

    Attributes:
        rows: How many rows have a label that names an order.
        read: Rows where an order was read.
        agrees: Rows where their order is among the orders read.
        strictly: Rows where their order is the only one read.
        differs: Rows where an order was read and theirs is not among them.
        not_read: Settled rows where no order was read.
        not_settled: Rows whose verdict is ``UNDETERMINED``.
        not_scanned: Rows with no source the scanner could use.
    """

    rows: int = Field(..., ge=0)
    read: int = Field(..., ge=0)
    agrees: int = Field(..., ge=0)
    strictly: int = Field(..., ge=0)
    differs: int = Field(..., ge=0)
    not_read: int = Field(..., ge=0)
    not_settled: int = Field(..., ge=0)
    not_scanned: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _counts_add_up(self) -> OrderCounts:
        if self.read != self.agrees + self.differs:
            raise ValueError("read must be the rows that agree and the rows that differ")
        if self.rows != self.read + self.not_read + self.not_settled + self.not_scanned:
            raise ValueError("rows must be the read, the not read, the not settled and the rest")
        if self.strictly > self.agrees:
            raise ValueError("more rows agree strictly than agree")
        return self


class ComparisonRow(StrictAuditModel):
    """One address, as a table of the page shows it.

    Attributes:
        address: The address, in lowercase.
        protocol: Their name for the protocol, made safe to show.
        label: Their label.
        confidence: How sure they say they are of it.
        name: The name of the contract behind the address, made safe to show:
            the implementation's when a proxy was followed. Empty when no
            source was scanned.
        behind_proxy: Whether the name is an implementation's.
        status: Whether its source was scanned.
        verdict: The scanner's verdict.
        key_only: For a key-only path, whether every reached check is key-only
            or only some are. ``None`` for any other verdict.
        outcome: How the verdict stands beside their label.
        order: How the orders read stand beside their label, or ``None`` when
            their label names no order.
        orders: Each order read on a line of the address.
        seen_before: Whether the address had been compared before the split.
    """

    address: str = Field(..., pattern=_ADDRESS)
    protocol: str = Field(..., min_length=1, max_length=_SHOWN_CHARS)
    label: EcdsaOrder
    confidence: Confidence
    name: str = Field(..., max_length=_SHOWN_CHARS)
    behind_proxy: bool
    status: Status
    verdict: Verdict
    key_only: KeyOnlyScope | None
    outcome: Outcome
    order: OrderOutcome | None
    orders: list[SignerOrder]
    seen_before: bool

    @model_validator(mode="after")
    def _row_fits_together(self) -> ComparisonRow:
        if (self.status == Status.SCANNED) != (self.verdict != Verdict.NOT_SCANNED):
            raise ValueError("only an address that was not scanned has the verdict NOT_SCANNED")
        if self.status != Status.SCANNED and (self.name or self.behind_proxy or self.orders):
            raise ValueError("an address that was not scanned has no name and no orders")
        if (self.key_only is not None) != (self.verdict == Verdict.KEY_ONLY_PATH):
            raise ValueError("a key-only path, and no other verdict, says how far it reaches")
        if (self.outcome == Outcome.NOT_SCANNED) != (self.verdict == Verdict.NOT_SCANNED):
            raise ValueError("the outcome NOT_SCANNED is for an address that was not scanned")
        if (self.outcome == Outcome.NOT_SETTLED) != (self.verdict == Verdict.UNDETERMINED):
            raise ValueError("the outcome NOT_SETTLED is for the verdict UNDETERMINED")
        if self.orders != sorted(set(self.orders)) or SignerOrder.NOT_READ in self.orders:
            raise ValueError("orders must hold each order read once, in order")
        if self.order is not self._order_from_the_rest():
            raise ValueError("order does not follow from their label, the verdict and the orders")
        return self

    def _order_from_the_rest(self) -> OrderOutcome | None:
        """What ``evals.curated_check.order_outcome`` gives for a record like this row."""
        theirs = THEIR_ORDER.get(self.label)
        if theirs is None:
            return None
        if self.verdict == Verdict.NOT_SCANNED:
            return OrderOutcome.NOT_SCANNED
        if self.verdict == Verdict.UNDETERMINED:
            return OrderOutcome.NOT_SETTLED
        if not self.orders:
            return OrderOutcome.NOT_READ
        return OrderOutcome.AGREES if theirs in self.orders else OrderOutcome.DIFFERS


class HeldHalf(StrictAuditModel):
    """The one scan of the held half.

    Attributes:
        counts: How its rows stand beside their labels.
        read_before: The scanned addresses that run only contracts whose
            sources the current scan of the open half had already read.
        fresh: The other scanned addresses: each holds at least one contract
            whose sources had not been read.
        by_confidence: The scan, for each confidence they state.
        order: The order of the two checks, for their labels that name one.
        rows: One row for each held address, in the order of the open rows.
    """

    counts: Counts
    read_before: Counts
    fresh: Counts
    by_confidence: list[ConfidenceCounts]
    order: OrderCounts
    rows: list[ComparisonRow] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _figures_are_those_of_the_rows(self) -> HeldHalf:
        if [part.confidence for part in self.by_confidence] != list(Confidence):
            raise ValueError("by_confidence must hold each confidence once, in order")
        places = [(ROW_ORDER.index(row.outcome), row.address) for row in self.rows]
        if places != sorted(places):
            raise ValueError("rows must be in order of outcome, then of address")
        if any(row.seen_before for row in self.rows):
            raise ValueError("no held address was compared before the split")
        if not _counts_of(self.rows, self.counts):
            raise ValueError("the held counts are not those of the held rows")
        for confidence_part in self.by_confidence:
            part = [row for row in self.rows if row.confidence == confidence_part.confidence]
            if not _counts_of(part, confidence_part):
                raise ValueError("by_confidence does not count the rows of each confidence")
        if _order_counts(self.rows) != self.order:
            raise ValueError("order is not the count of the rows whose label names an order")
        if self.read_before.not_scanned or self.fresh.not_scanned:
            raise ValueError("read_before and fresh count only addresses that were scanned")
        for field in ("agrees", "strictly", "differs", "not_settled"):
            parts = getattr(self.read_before, field) + getattr(self.fresh, field)
            if parts != getattr(self.counts, field):
                raise ValueError("read_before and fresh must add up to the scanned rows")
        return self


class WebsiteComparison(StrictAuditModel):
    """Everything the Comparison page shows that comes from data.

    Attributes:
        source: Where their labels come from.
        split: The two halves of their list.
        scans: The counts of every scan of the open half, oldest first. The
            first is the measurement and the last is the current one.
        unseen: The current scan without the addresses compared before the split.
        first_unseen: The first scan without them.
        by_label: The current scan, for each of their labels.
        by_confidence: The current scan, for each confidence they state.
        order: The order of the two checks in the current scan.
        order_unseen: The same without the addresses compared before the split.
        rows: One row for each open address: where the verdict differs first,
            then not settled, agreeing and not scanned, each by address.
        held: The one scan of the held half.
    """

    source: Source
    split: SplitFacts
    scans: list[ScanCounts] = Field(..., min_length=1)
    unseen: Counts
    first_unseen: Counts
    by_label: list[LabelCounts]
    by_confidence: list[ConfidenceCounts]
    order: OrderCounts
    order_unseen: OrderCounts
    rows: list[ComparisonRow] = Field(..., min_length=1)
    held: HeldHalf

    @model_validator(mode="after")
    def _figures_are_those_of_the_rows(self) -> WebsiteComparison:
        if [scan.scan for scan in self.scans] != list(range(1, len(self.scans) + 1)):
            raise ValueError("scans must be numbered from 1, in order")
        if {scan.rows for scan in self.scans} != {self.split.open}:
            raise ValueError("every scan must hold the open half")
        if [part.label for part in self.by_label] != list(EcdsaOrder):
            raise ValueError("by_label must hold each of their labels once, in order")
        if [part.confidence for part in self.by_confidence] != list(Confidence):
            raise ValueError("by_confidence must hold each confidence once, in order")
        addresses = [row.address for row in self.rows]
        if len(set(addresses)) != len(addresses):
            raise ValueError("an address has two rows")
        places = [(ROW_ORDER.index(row.outcome), row.address) for row in self.rows]
        if places != sorted(places):
            raise ValueError("rows must be in order of outcome, then of address")
        if not _counts_of(self.rows, self.scans[-1]):
            raise ValueError("the current scan's counts are not those of the rows")
        rest = [row for row in self.rows if not row.seen_before]
        if len(self.rows) - len(rest) != self.split.seen_before:
            raise ValueError("seen_before is not the count of the rows seen before")
        if not _counts_of(rest, self.unseen):
            raise ValueError("unseen is not the count of the rows not seen before")
        if self.first_unseen.rows != self.unseen.rows:
            raise ValueError("first_unseen must count the rows that unseen counts")
        for label_part in self.by_label:
            part = [row for row in self.rows if row.label == label_part.label]
            if not _counts_of(part, label_part):
                raise ValueError("by_label does not count the rows of each label")
        for confidence_part in self.by_confidence:
            part = [row for row in self.rows if row.confidence == confidence_part.confidence]
            if not _counts_of(part, confidence_part):
                raise ValueError("by_confidence does not count the rows of each confidence")
        if _order_counts(self.rows) != self.order:
            raise ValueError("order is not the count of the rows whose label names an order")
        if _order_counts(rest) != self.order_unseen:
            raise ValueError("order_unseen is not the count of the rows not seen before")
        if self.held.counts.rows != self.split.held:
            raise ValueError("the held scan must hold the held half")
        if set(addresses) & {row.address for row in self.held.rows}:
            raise ValueError("an address is in both halves")
        if len(self.rows) + len(self.held.rows) != self.source.labels:
            raise ValueError("the two halves must hold every label")
        return self


def _counts_of(rows: Sequence[ComparisonRow], stated: Counts) -> bool:
    """Whether ``stated`` counts the outcomes of ``rows``.

    Strict agreement needs the whole record of an address, which a row of the
    page does not hold, so ``strictly`` is not checked here.
    """
    found = {kind: sum(row.outcome == kind for row in rows) for kind in Outcome}
    return (
        stated.rows == len(rows)
        and stated.agrees == found[Outcome.AGREES]
        and stated.differs == found[Outcome.DIFFERS]
        and stated.not_settled == found[Outcome.NOT_SETTLED]
        and stated.not_scanned == found[Outcome.NOT_SCANNED]
    )


def _order_counts(rows: Sequence[ComparisonRow]) -> OrderCounts:
    """Count the order outcomes of some rows of the page."""
    named = [row for row in rows if row.order is not None]
    agrees = [row for row in named if row.order == OrderOutcome.AGREES]
    differs = sum(row.order == OrderOutcome.DIFFERS for row in named)
    return OrderCounts(
        rows=len(named),
        read=len(agrees) + differs,
        agrees=len(agrees),
        strictly=sum(len(row.orders) == 1 for row in agrees),
        differs=differs,
        not_read=sum(row.order == OrderOutcome.NOT_READ for row in named),
        not_settled=sum(row.order == OrderOutcome.NOT_SETTLED for row in named),
        not_scanned=sum(row.order == OrderOutcome.NOT_SCANNED for row in named),
    )


def _from_tally(counted: Tally) -> dict[str, int]:
    return {
        "rows": counted.rows,
        "settled": counted.answered,
        "agrees": counted.agrees,
        "strictly": counted.strictly,
        "differs": counted.differs,
        "not_settled": counted.not_settled,
        "not_scanned": counted.not_scanned,
    }


def _from_order_tally(counted: OrderTally) -> OrderCounts:
    return OrderCounts(
        rows=counted.rows,
        read=counted.read,
        agrees=counted.agrees,
        strictly=counted.strictly,
        differs=counted.differs,
        not_read=counted.not_read,
        not_settled=counted.not_settled,
        not_scanned=counted.not_scanned,
    )


def _row(row: Row, seen: bool) -> ComparisonRow:
    record = row.record
    return ComparisonRow(
        address=record.address,
        protocol=display_name(row.label.protocol),
        label=row.label.ecdsa_order,
        confidence=row.label.confidence,
        name=display_name(record.contracts[-1].name) if record.contracts else "",
        behind_proxy=len(record.contracts) > 1,
        status=record.status,
        verdict=record.verdict,
        key_only=record.scope,
        outcome=row.outcome,
        order=row.order,
        orders=sorted(record.orders),
        seen_before=seen,
    )


def _in_page_order(rows: Sequence[ComparisonRow]) -> list[ComparisonRow]:
    return sorted(rows, key=lambda row: (ROW_ORDER.index(row.outcome), row.address))


def _held_half(found: Sequence[Row], read: frozenset[str]) -> HeldHalf:
    """The held half's figures and rows.

    Args:
        found: The held scan beside their labels.
        read: The digest of each set of sources the open half's current scan read.
    """
    scanned = [row for row in found if row.record.contracts]
    before = [
        row
        for row in scanned
        if all(contract.sources_digest in read for contract in row.record.contracts)
    ]
    fresh = [row for row in scanned if row not in before]
    return HeldHalf.model_validate(
        {
            "counts": _from_tally(tally(found)),
            "read_before": _from_tally(tally(before)),
            "fresh": _from_tally(tally(fresh)),
            "by_confidence": [
                {
                    "confidence": confidence,
                    **_from_tally(
                        tally([row for row in found if row.label.confidence == confidence])
                    ),
                }
                for confidence in Confidence
            ],
            "order": _from_order_tally(order_tally(found)),
            "rows": _in_page_order([_row(row, False) for row in found]),
        }
    )


def build_website_comparison(
    labels: TheirLabels,
    split: Split,
    runs: Sequence[CuratedRun],
    held: CuratedRun,
) -> WebsiteComparison:
    """The page's data, from their labels, the split and the scans of the two halves.

    Args:
        labels: Their labels.
        split: The two halves.
        runs: Every scan of the open half, oldest first. The last is the current one.
        held: The one scan of the held half.

    Raises:
        CuratedError: The split or a run is not for these labels, or a run does
            not hold its half.
        ValueError: No run of the open half is given, a run in ``runs`` is not
            of the open half, or ``held`` is not of the held half.
    """
    if not runs:
        raise ValueError("at least one scan of the open half is needed")
    if any(run.half != Half.OPEN for run in runs) or held.half != Half.HELD:
        raise ValueError("runs must be of the open half and held of the held half")
    scans = [compare(labels, split, run) for run in runs]
    read = frozenset(
        contract.sources_digest for record in runs[-1].records for contract in record.contracts
    )
    first, current = scans[0], scans[-1]
    seen = set(split.seen_before)
    rows = _in_page_order([_row(row, row.label.address in seen) for row in current])
    return WebsiteComparison.model_validate(
        {
            "source": Source(
                repository=labels.repository,
                commit=labels.commit,
                path=labels.path,
                licence=labels.licence,
                labels=len(labels.labels),
            ),
            "split": SplitFacts(
                seed=split.seed,
                open=len(split.open),
                held=len(split.held),
                seen_before=len(split.seen_before),
            ),
            "scans": [
                {"scan": number, **_from_tally(tally(found))}
                for number, found in enumerate(scans, start=1)
            ],
            "unseen": _from_tally(tally(unseen(current, split))),
            "first_unseen": _from_tally(tally(unseen(first, split))),
            "by_label": [
                {
                    "label": order,
                    **_from_tally(
                        tally([row for row in current if row.label.ecdsa_order == order])
                    ),
                }
                for order in EcdsaOrder
            ],
            "by_confidence": [
                {
                    "confidence": confidence,
                    **_from_tally(
                        tally([row for row in current if row.label.confidence == confidence])
                    ),
                }
                for confidence in Confidence
            ],
            "order": _from_order_tally(order_tally(current)),
            "order_unseen": _from_order_tally(order_tally(unseen(current, split))),
            "rows": rows,
            "held": _held_half(compare(labels, split, held), read),
        }
    )


def build_committed_website_comparison() -> WebsiteComparison:
    """The page's data, from the files committed under ``evals/curated/``."""
    return build_website_comparison(
        load_labels(),
        load_split(),
        [load_run(path) for path in SCAN_PATHS],
        load_run(HELD_RESULTS_PATH),
    )


def render_website_comparison(comparison: WebsiteComparison) -> str:
    """The data as the file holds it: indented JSON with a final newline."""
    return comparison.model_dump_json(indent=2) + "\n"


def write_website_comparison(comparison: WebsiteComparison, path: Path = DEFAULT_OUTPUT) -> None:
    """Write the data to the website data directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_website_comparison(comparison), encoding="utf-8")


def load_website_comparison(path: Path = DEFAULT_OUTPUT) -> WebsiteComparison:
    """Load and validate the published data.

    Raises:
        WebsiteComparisonError: The file is missing or does not fit the schema.
    """
    if not path.is_file():
        raise WebsiteComparisonError(f"website comparison not found: {path}")
    try:
        return WebsiteComparison.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise WebsiteComparisonError(f"invalid website comparison {path}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Where to write the comparison page's data",
    )
    args = parser.parse_args(argv)
    comparison = build_committed_website_comparison()
    write_website_comparison(comparison, args.output)
    first, current = comparison.scans[0], comparison.scans[-1]
    print(f"Wrote {args.output}")
    held = comparison.held.counts
    print(f"  {len(comparison.rows)} open addresses, {len(comparison.held.rows)} held")
    print(f"  held half: {held.agrees} of {held.settled} agree, {held.differs} differ")
    print(f"  first scan: {first.agrees} of {first.settled} settled verdicts agree")
    print(
        f"  scan {current.scan}: {current.agrees} of {current.settled} agree, "
        f"{current.differs} differ"
    )
    print(
        f"  order of the two checks: {comparison.order.agrees} of {comparison.order.read} "
        f"read agree"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
