#!/usr/bin/env python3
"""Say what changed between two runs of the survey of the same addresses.

The pilot survey reads a fixed list of deployed contracts
(``evals/survey/selection.json``). A scheduled workflow reads the same addresses again
and hands the stored run (``evals/survey/results.json``) and the new one to this
module, which says what differs. It is deterministic: it makes no network call and no
model call, and reads only the two files it is given.

A difference at an address has one of three causes, and the module tells them apart:

* ``PUBLISHED``: what is published for the address changed. It gained or lost its
  verification, a proxy names another implementation, or the published sources of one
  of its contracts have another digest.
* ``SCANNER``: the published sources are the same and the answers differ, so the
  scanner changed since the stored run was made.
* ``EITHER``: source the scanner could not use is involved. New source or a scanner
  that reads more can both explain it.

Two things are not compared. A sink's note is a sentence, and its wording changes with
the scanner. A check order is compared only where both runs read it: a stored run
written before the scanner read orders holds none.

Print the comparison of two runs:

    python evals/survey_track.py --before evals/survey/results.json --after new.json

A change is noteworthy when what is published changed or a verdict changed. The
workflow opens an issue only for a noteworthy change.

Contract names come from a public registry. A survey file holds a name only when it is
a Solidity identifier, and the report writes each one as code. Source names are never
written: one can be a path on the machine of whoever verified the contract.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import ValidationError  # noqa: E402

from deployed.survey import (  # noqa: E402
    Status,
    Survey,
    SurveyedContract,
    SurveyRecord,
    SurveySink,
    Verdict,
)
from schemas.audit_schema import SignerOrder  # noqa: E402

DEFAULT_BEFORE = ROOT / "evals" / "survey" / "results.json"
MAX_SURVEY_FILE_BYTES = 16 * 1024 * 1024
MAX_NAME_CHARS = 60
ISSUE_TITLE = "chore: the surveyed contracts changed since the stored run"
ISSUE_LABEL = "evals"


class TrackingError(Exception):
    """Raised when two runs cannot be read or cannot be compared."""


class Cause(StrEnum):
    """Why an address differs between two runs. See the module's own description."""

    PUBLISHED = "PUBLISHED"
    SCANNER = "SCANNER"
    EITHER = "EITHER"


CAUSE_HEADINGS: dict[Cause, str] = {
    Cause.PUBLISHED: "What is published for the address changed",
    Cause.EITHER: "Source the scanner could not use is involved",
    Cause.SCANNER: "The same published sources, and the scanner answers differently",
}


@dataclass(frozen=True)
class AddressChange:
    """What differs at one address between the earlier run and the later one.

    Attributes:
        rank: The address's place on the selection.
        address: The address.
        name: The name of the contract at the address, from the later run when it was
            scanned there, else from the earlier one, else empty.
        cause: Why it differs.
        status: The status before and after, when it changed.
        verdict: The verdict before and after, when it changed.
        implementations_added: Implementations the later run names and the earlier does not.
        implementations_removed: The reverse.
        sources_changed: Contracts in both runs whose published sources have another digest.
        answers_changed: Contracts in both runs whose scanner answers differ.
    """

    rank: int
    address: str
    name: str
    cause: Cause
    status: tuple[Status, Status] | None = None
    verdict: tuple[Verdict, Verdict] | None = None
    implementations_added: tuple[str, ...] = ()
    implementations_removed: tuple[str, ...] = ()
    sources_changed: tuple[str, ...] = ()
    answers_changed: tuple[str, ...] = ()

    @property
    def noteworthy(self) -> bool:
        """Whether a person should look: what is published changed, or a verdict did."""
        return self.cause is not Cause.SCANNER or self.verdict is not None


@dataclass(frozen=True)
class Tracking:
    """The comparison of two runs of one selection.

    Attributes:
        addresses: How many addresses the selection holds.
        changes: One entry for each address that differs, in order of rank.
        verdicts_before: How many addresses had each verdict in the earlier run.
        verdicts_after: The same for the later run.
    """

    addresses: int
    changes: tuple[AddressChange, ...]
    verdicts_before: dict[Verdict, int]
    verdicts_after: dict[Verdict, int]

    @property
    def noteworthy(self) -> tuple[AddressChange, ...]:
        """The changes a person should look at."""
        return tuple(change for change in self.changes if change.noteworthy)


# --- Comparing ---------------------------------------------------------------------------


def _place(sink: SurveySink) -> tuple[str, int, str]:
    return (sink.source, sink.line, sink.pattern)


def same_answers(before: SurveyedContract, after: SurveyedContract) -> bool:
    """Return whether the scanner said the same of one contract in both runs.

    Notes are not compared. An order is compared only where both runs read it.
    """
    flags_before = (before.sources_scanned, before.entry_points_found, before.forwards_calls)
    flags_after = (after.sources_scanned, after.entry_points_found, after.forwards_calls)
    if flags_before != flags_after or len(before.sinks) != len(after.sinks):
        return False
    pairs = zip(sorted(before.sinks, key=_place), sorted(after.sinks, key=_place), strict=True)
    for one, other in pairs:
        if _place(one) != _place(other) or one.signer_support is not other.signer_support:
            return False
        both_read = SignerOrder.NOT_READ not in (one.order, other.order)
        if both_read and one.order is not other.order:
            return False
    return True


def _implementations(record: SurveyRecord) -> set[str]:
    scanned = {contract.address for contract in record.contracts}
    return (scanned | {item.address for item in record.unscanned}) - {record.address}


def _name(record: SurveyRecord) -> str:
    return record.contracts[0].name if record.contracts else ""


def compare_records(before: SurveyRecord, after: SurveyRecord) -> AddressChange | None:
    """Return what differs at one address, or ``None`` when nothing does.

    Raises:
        TrackingError: The two records are not of the same address.
    """
    if (before.rank, before.address) != (after.rank, after.address):
        raise TrackingError("the two records are not of the same address")
    status = None if before.status is after.status else (before.status, after.status)
    verdict = None if before.verdict is after.verdict else (before.verdict, after.verdict)
    named_before, named_after = _implementations(before), _implementations(after)
    unscanned_before = {item.address: item.status for item in before.unscanned}
    unscanned_after = {item.address: item.status for item in after.unscanned}
    scanned_before = {contract.address: contract for contract in before.contracts}
    scanned_after = {contract.address: contract for contract in after.contracts}
    in_both = sorted(set(scanned_before) & set(scanned_after))
    sources = tuple(
        address
        for address in in_both
        if scanned_before[address].sources_digest != scanned_after[address].sources_digest
    )
    answers = tuple(
        address
        for address in in_both
        if address not in sources
        and not same_answers(scanned_before[address], scanned_after[address])
    )
    unscanned_differs = unscanned_before != unscanned_after
    differs = (
        status is not None
        or verdict is not None
        or named_before != named_after
        or unscanned_differs
        or bool(sources)
        or bool(answers)
    )
    if not differs:
        return None
    if status is not None:
        unusable = Status.NOT_USABLE in status
        cause = Cause.EITHER if unusable else Cause.PUBLISHED
    elif named_before != named_after or sources:
        cause = Cause.PUBLISHED
    elif unscanned_differs:
        moved = {
            state
            for address in set(unscanned_before) | set(unscanned_after)
            if unscanned_before.get(address) is not unscanned_after.get(address)
            for state in (unscanned_before.get(address), unscanned_after.get(address))
        }
        cause = Cause.EITHER if Status.NOT_USABLE in moved else Cause.PUBLISHED
    else:
        cause = Cause.SCANNER
    return AddressChange(
        rank=after.rank,
        address=after.address,
        name=_name(after) or _name(before),
        cause=cause,
        status=status,
        verdict=verdict,
        implementations_added=tuple(sorted(named_after - named_before)),
        implementations_removed=tuple(sorted(named_before - named_after)),
        sources_changed=sources,
        answers_changed=answers,
    )


def compare_surveys(before: Survey, after: Survey) -> Tracking:
    """Compare two runs of one selection.

    Raises:
        TrackingError: The two runs are not of the same selection.
    """
    if before.selection != after.selection:
        raise TrackingError("the two runs are not of the same selection")
    changes = []
    for one, other in zip(before.records, after.records, strict=True):
        change = compare_records(one, other)
        if change is not None:
            changes.append(change)
    return Tracking(
        addresses=len(after.records),
        changes=tuple(changes),
        verdicts_before=dict(before.summary.verdicts),
        verdicts_after=dict(after.summary.verdicts),
    )


# --- Reading -----------------------------------------------------------------------------


def read_survey(path: Path) -> Survey:
    """Read a survey file.

    Raises:
        TrackingError: The file cannot be read, is too large, or is not a survey. The
            message names the file and never the directory it is in.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SURVEY_FILE_BYTES + 1)
    except OSError as exc:
        raise TrackingError(f"{path.name} cannot be read: {type(exc).__name__}") from exc
    if len(data) > MAX_SURVEY_FILE_BYTES:
        raise TrackingError(f"{path.name} is larger than {MAX_SURVEY_FILE_BYTES} bytes")
    try:
        return Survey.model_validate_json(data)
    except ValidationError as exc:
        raise TrackingError(
            f"{path.name} is not a survey: {exc.error_count()} problems found"
        ) from exc


# --- Writing -----------------------------------------------------------------------------


def _code(text: str) -> str:
    return f"`{text}`"


def _shown_name(name: str) -> str:
    return name if len(name) <= MAX_NAME_CHARS else name[:MAX_NAME_CHARS] + "..."


def describe_change(change: AddressChange) -> str:
    """Return one line of Markdown for one changed address."""
    parts: list[str] = []
    if change.status is not None:
        parts.append(f"status {_code(change.status[0].value)} to {_code(change.status[1].value)}")
    if change.verdict is not None:
        parts.append(
            f"verdict {_code(change.verdict[0].value)} to {_code(change.verdict[1].value)}"
        )
    parts.extend(f"implementation {_code(item)} added" for item in change.implementations_added)
    parts.extend(f"implementation {_code(item)} removed" for item in change.implementations_removed)
    parts.extend(f"published sources of {_code(item)} changed" for item in change.sources_changed)
    parts.extend(f"answers for {_code(item)} differ" for item in change.answers_changed)
    if not parts:
        parts.append("an implementation that was not scanned has another status")
    name = f" ({_code(_shown_name(change.name))})" if change.name else ""
    return f"- Rank {change.rank}, {_code(change.address)}{name}: " + "; ".join(parts) + "."


def format_report(tracking: Tracking, *, today: str, before_name: str) -> str:
    """Return the comparison as Markdown, for a job summary or an issue.

    Args:
        tracking: The comparison.
        today: The date of the later run, as ``YYYY-MM-DD``.
        before_name: What to call the earlier run, such as its path in the repository.
    """
    changed = len(tracking.changes)
    lines = [
        f"### Survey tracking, {today}",
        "",
        f"The {tracking.addresses} surveyed addresses were read again from Sourcify and "
        f"compared with {_code(before_name)}.",
        "",
    ]
    if not tracking.changes:
        lines.append(f"Nothing changed at any of the {tracking.addresses} addresses.")
    else:
        lines.append(
            f"{changed} of {tracking.addresses} addresses differ, and "
            f"{len(tracking.noteworthy)} of those need a look: what is published changed, or "
            "a verdict did."
        )
    lines += ["", "| Verdict | Stored run | This run |", "| :--- | ---: | ---: |"]
    for verdict in Verdict:
        lines.append(
            f"| {_code(verdict.value)} | {tracking.verdicts_before.get(verdict, 0)} | "
            f"{tracking.verdicts_after.get(verdict, 0)} |"
        )
    for cause, heading in CAUSE_HEADINGS.items():
        found = [change for change in tracking.changes if change.cause is cause]
        if not found:
            continue
        lines += ["", f"#### {heading} ({len(found)})", ""]
        lines += [describe_change(change) for change in found]
    return "\n".join(lines) + "\n"


def format_issue(report: str) -> str:
    """Return the body of the issue the workflow opens, in the repository's three sections."""
    return (
        "## Context\n\n"
        "The scheduled survey tracking read the surveyed addresses again and found a "
        "difference from the stored run that needs a look. Nothing in the repository was "
        "changed by the run.\n\n"
        f"{report}\n"
        "## Technical Requirements\n\n"
        "- Read each address listed above and confirm the new verdict against its verified "
        "source, as `evals/survey/verdict_labels.json` does for the stored run.\n"
        "- Store a new run of the survey beside the earlier ones and keep the current "
        "`evals/survey/results.json` as an earlier run.\n"
        "- Rebuild the site's survey data with `python evals/website_survey.py` and bring "
        "the README's survey figures in line.\n\n"
        "## Acceptance Criteria\n\n"
        "- [ ] The stored run is the new one, and `pytest` passes.\n"
        "- [ ] The Survey page and the README give the new run's figures.\n"
        "- [ ] Each changed verdict has been checked by reading the contract.\n"
    )


# --- Command -----------------------------------------------------------------------------


def _iso_today(value: str | None) -> str:
    if value is None:
        return date.today().isoformat()
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise TrackingError("the date is written YYYY-MM-DD") from exc


def _shown_path(path: Path) -> str:
    resolved = path.resolve()
    if resolved.is_relative_to(ROOT):
        return resolved.relative_to(ROOT).as_posix()
    return path.name


def main(argv: Sequence[str] | None = None, *, today: str | None = None) -> int:
    """Compare two runs from the command line. Returns the exit code.

    The code is 0 whether or not anything changed, and 2 when the runs cannot be compared.
    """
    parser = argparse.ArgumentParser(
        description="Say what changed between two runs of the survey of the same addresses."
    )
    parser.add_argument("--before", type=Path, default=DEFAULT_BEFORE, help="The stored run")
    parser.add_argument("--after", type=Path, required=True, help="The new run")
    parser.add_argument("--report", type=Path, default=None, help="Write the report here too")
    parser.add_argument(
        "--issue-body", type=Path, default=None, help="Write the body of an issue here"
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Append changed=, noteworthy= and their counts here, for a workflow step",
    )
    args = parser.parse_args(argv)
    try:
        day = _iso_today(today)
        tracking = compare_surveys(read_survey(args.before), read_survey(args.after))
        report = format_report(tracking, today=day, before_name=_shown_path(args.before))
        if args.report is not None:
            args.report.write_text(report, encoding="utf-8")
        if args.issue_body is not None:
            args.issue_body.write_text(format_issue(report), encoding="utf-8")
        if args.github_output is not None:
            with args.github_output.open("a", encoding="utf-8") as handle:
                handle.write(
                    f"changed={str(bool(tracking.changes)).lower()}\n"
                    f"noteworthy={str(bool(tracking.noteworthy)).lower()}\n"
                    f"changed_count={len(tracking.changes)}\n"
                    f"noteworthy_count={len(tracking.noteworthy)}\n"
                )
    except TrackingError as exc:
        print(f"tracking failed: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"tracking failed: a file could not be written: {type(exc).__name__}", file=sys.stderr
        )
        return 2
    print(report, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
