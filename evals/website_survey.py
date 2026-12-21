#!/usr/bin/env python3
"""Write the pilot survey's figures and rows for the website's Survey page.

The page reads ``website/data/survey.json`` instead of holding numbers in its
HTML. This module builds that file from the committed survey: the selection,
the results of three of its runs (the current run and the first two) and the
labels written by reading. Everything here is deterministic; there are no
network or LLM calls.

The verdicts and the rows are those of the current run. The checks by reading
were made on the second run, and the scanner was changed afterwards with their
result known. So the file keeps what each check found on the run it was made
on, beside what the current run gives for the same labels.

Names in the results come from a public registry, so they are text from a
stranger. ``display_name`` cuts them and replaces every character that is not
printable before they are stored; the page then writes them as text.
"""

from __future__ import annotations

import argparse
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, ValidationError, model_validator  # noqa: E402

from deployed.survey import (  # noqa: E402
    ACCEPTING,
    UNSETTLED,
    KeyOnlyScope,
    Status,
    Survey,
    SurveyRecord,
    Verdict,
)
from evals.survey_check import (  # noqa: E402
    FIRST_LABELS_PATH,
    FIRST_RESULTS_PATH,
    SECOND_RESULTS_PATH,
    Agreement,
    HandLabels,
    SurveyCheckError,
    compare,
    eligible_positions,
    load_labels,
    load_survey,
)
from evals.verdict_check import (  # noqa: E402
    CORRESPONDING_VERDICT,
    VERDICT_LABELS_PATH,
    ReaderLabel,
    VerdictLabels,
    compare_verdicts,
    load_verdict_labels,
)
from schemas.audit_schema import SignerSupport, StrictAuditModel  # noqa: E402

DEFAULT_OUTPUT = ROOT / "website" / "data" / "survey.json"

MAX_NAME_CHARS = 48
"""The most characters of a contract's name the page shows."""

_CUT = "..."
_ADDRESS = r"^0x[0-9a-f]{40}\z"


class WebsiteSurveyError(Exception):
    """Raised when the published survey file is missing or invalid."""


class SelectionFacts(StrictAuditModel):
    """The selection rule's numbers, as the page states them."""

    chain_id: int = Field(..., ge=1)
    first_block: int = Field(..., ge=0)
    last_block: int = Field(..., ge=0)
    step: int = Field(..., ge=1)
    blocks_sampled: int = Field(..., ge=1)
    transactions_counted: int = Field(..., ge=0)
    addresses: int = Field(..., ge=1)
    skipped_without_code: int = Field(..., ge=0)
    skipped_delegations: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _blocks_are_in_order(self) -> SelectionFacts:
        if self.first_block > self.last_block:
            raise ValueError("first_block must not be after last_block")
        return self


class VerdictCount(StrictAuditModel):
    """How many surveyed addresses have one verdict."""

    verdict: Verdict
    addresses: int = Field(..., ge=0)


class AnswerCount(StrictAuditModel):
    """How many sinks of one surveyed address have one signer answer."""

    answer: SignerSupport
    lines: int = Field(..., ge=1)


class CheckDifference(StrictAuditModel):
    """A label the scanner does not agree with.

    Attributes:
        contract: The contract's name, made safe to show.
        line_ref: The file name without its folders, and the line.
        expected: The answer found by reading.
        found: The scanner's answer.
    """

    contract: str = Field(..., min_length=1, max_length=MAX_NAME_CHARS + len(_CUT))
    line_ref: str = Field(..., min_length=1, max_length=MAX_NAME_CHARS + len(_CUT) + 12)
    expected: SignerSupport
    found: SignerSupport

    @model_validator(mode="after")
    def _answers_differ(self) -> CheckDifference:
        if self.expected == self.found:
            raise ValueError("a difference needs two different answers")
        return self


class ReadingCheck(StrictAuditModel):
    """The check of single lines against labels written by reading.

    It was made on the second run, which the sample was drawn for. ``agreed``,
    the interval and ``differences`` are what it found then.

    Attributes:
        seed: The seed the sample was drawn with.
        drawn_from: How many sinks the sample was drawn from.
        left_out: How many sinks were kept out because the first run labelled them.
        labelled: How many sinks were labelled.
        agreed: How many labels the scanner agreed with on that run.
        agreed_now: How many of the same labels the current run agrees with.
            Not a measurement: the scanner was changed with the labels known.
        interval_low_percent: The lower end of an exact 95% interval for the
            agreement, in whole percent.
        differences: The labels the scanner did not agree with on that run.
        second_reader_agreed: How many labels a second reader gave alike, or
            ``None`` when nobody else labelled the sample.
    """

    seed: int = Field(..., ge=0)
    drawn_from: int = Field(..., ge=1)
    left_out: int = Field(..., ge=0)
    labelled: int = Field(..., ge=1)
    agreed: int = Field(..., ge=0)
    agreed_now: int = Field(..., ge=0)
    interval_low_percent: int = Field(..., ge=0, le=100)
    differences: list[CheckDifference]
    second_reader_agreed: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _counts_fit_together(self) -> ReadingCheck:
        if self.labelled > self.drawn_from:
            raise ValueError("more sinks labelled than the sample was drawn from")
        if self.agreed + len(self.differences) != self.labelled:
            raise ValueError("agreed and differences must add up to labelled")
        if self.agreed_now > self.labelled:
            raise ValueError("the current run agrees with more labels than there are")
        if self.second_reader_agreed is not None and self.second_reader_agreed > self.labelled:
            raise ValueError("the second reader agreed on more labels than there are")
        if self.interval_low_percent != interval_low_percent(self.agreed, self.labelled):
            raise ValueError("interval_low_percent does not match the counts")
        return self


class VerdictDifferenceRow(StrictAuditModel):
    """An address whose verdict does not agree with the reading of its contract.

    Attributes:
        rank: The address's place on the selection.
        contract: The contract's name, made safe to show.
        read: What the readers answered.
        found: The scanner's verdict.
    """

    rank: int = Field(..., ge=1)
    contract: str = Field(..., min_length=1, max_length=MAX_NAME_CHARS + len(_CUT))
    read: ReaderLabel
    found: Verdict

    @model_validator(mode="after")
    def _answers_differ(self) -> VerdictDifferenceRow:
        if CORRESPONDING_VERDICT[self.read] == self.found:
            raise ValueError("a difference needs a verdict the reading does not agree with")
        return self


class VerdictTally(StrictAuditModel):
    """How the verdicts of one run compare with the reading.

    Attributes:
        agreed: How many verdicts agree with the reading.
        answered: How many addresses the scanner gave a verdict other than
            ``UNDETERMINED``.
        answered_agreed: How many of those verdicts agree with the reading.
    """

    agreed: int = Field(..., ge=0)
    answered: int = Field(..., ge=0)
    answered_agreed: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _counts_fit_together(self) -> VerdictTally:
        if not self.answered_agreed <= min(self.answered, self.agreed):
            raise ValueError("answered_agreed must not be more than answered or agreed")
        return self


class VerdictCheck(StrictAuditModel):
    """The check of every verdict against a reading of the whole contract.

    The counts and ``differences`` are those of the current run.

    Attributes:
        labelled: How many addresses were read.
        agreed: How many verdicts agree with the reading.
        answered: How many addresses the scanner gave a verdict other than
            ``UNDETERMINED``.
        answered_agreed: How many of those verdicts agree with the reading.
        readers_agreed: How many addresses the two readers answered alike.
        when_made: The same counts for the second run, which the labels were
            first compared with. The scanner was changed after that with the
            result known.
        differences: The addresses whose verdict does not agree, by rank.
    """

    labelled: int = Field(..., ge=1)
    agreed: int = Field(..., ge=0)
    answered: int = Field(..., ge=0)
    answered_agreed: int = Field(..., ge=0)
    readers_agreed: int = Field(..., ge=0)
    when_made: VerdictTally
    differences: list[VerdictDifferenceRow]

    @model_validator(mode="after")
    def _counts_fit_together(self) -> VerdictCheck:
        if self.agreed + len(self.differences) != self.labelled:
            raise ValueError("agreed and differences must add up to labelled")
        if not self.answered_agreed <= self.answered <= self.labelled:
            raise ValueError("answered_agreed, answered and labelled must not fall in size")
        if self.readers_agreed > self.labelled:
            raise ValueError("the readers agreed on more addresses than were read")
        made = self.when_made
        if made.agreed - made.answered_agreed > self.labelled - made.answered:
            raise ValueError("when_made counts more addresses than were read")
        ranks = [difference.rank for difference in self.differences]
        if ranks != sorted(set(ranks)):
            raise ValueError("differences must be in rank order, each rank once")
        return self


class FirstRun(StrictAuditModel):
    """The first run, kept as history.

    Attributes:
        labelled: How many sinks were labelled for it.
        agreed: How many labels the scanner agreed with then.
        agreed_after_fix: How many of the same labels the second run agreed
            with, after the fix that followed the first.
        agreed_now: How many of the same labels the current run agrees with.
        verdicts: The count of each verdict then.
        verdicts_changed: How many addresses had another verdict in the second run.
    """

    labelled: int = Field(..., ge=1)
    agreed: int = Field(..., ge=0)
    agreed_after_fix: int = Field(..., ge=0)
    agreed_now: int = Field(..., ge=0)
    verdicts: list[VerdictCount]
    verdicts_changed: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _counts_fit_together(self) -> FirstRun:
        if max(self.agreed, self.agreed_after_fix, self.agreed_now) > self.labelled:
            raise ValueError("more labels agreed than were given")
        _check_verdict_list(self.verdicts)
        return self


class SecondRun(StrictAuditModel):
    """The second run, kept as history. Both checks by reading were made on it.

    Attributes:
        verdicts: The count of each verdict then.
        verdicts_changed: How many addresses have another verdict in the current run.
        signer_lines: Sinks on a line that checks a signer, in that run. The
            sample of the line check was drawn from these.
    """

    verdicts: list[VerdictCount]
    verdicts_changed: int = Field(..., ge=0)
    signer_lines: int = Field(..., ge=0)

    @model_validator(mode="after")
    def _verdicts_are_listed_once(self) -> SecondRun:
        _check_verdict_list(self.verdicts)
        return self


class SurveyRow(StrictAuditModel):
    """One surveyed address, as the page's table shows it.

    Attributes:
        rank: Its place in the selection, from 1.
        address: The address, in lowercase.
        transactions: How many sampled transactions were sent to it.
        name: The name of the contract behind the address, made safe to show:
            the implementation's when the address is a proxy that was followed.
            Empty when no source was scanned.
        behind_proxy: Whether the name is an implementation's.
        unscanned_implementations: How many implementations could not be scanned.
        code_not_scanned: Whether the address runs code that was not scanned: an
            implementation that could not be, or code its fallback function hands
            calls to that no implementation was named for.
        status: Whether its source was scanned.
        verdict: The verdict.
        key_only: For a key-only path, whether every reached check is key-only
            or only some are. ``None`` for any other verdict.
        answers: The count of each signer answer among its sinks.
        checked: How many of its sinks were labelled by reading, for either sample.
        differing: How many of those labels the current run does not agree with.
        read: What the readers of the whole contract answered, or ``None`` for
            an address that was not scanned.
        reading_agrees: Whether the verdict agrees with that answer, or
            ``None`` for an address that was not scanned.
    """

    rank: int = Field(..., ge=1)
    address: str = Field(..., pattern=_ADDRESS)
    transactions: int = Field(..., ge=1)
    name: str = Field(..., max_length=MAX_NAME_CHARS + len(_CUT))
    behind_proxy: bool
    unscanned_implementations: int = Field(..., ge=0)
    code_not_scanned: bool
    status: Status
    verdict: Verdict
    key_only: KeyOnlyScope | None
    answers: list[AnswerCount]
    checked: int = Field(..., ge=0)
    differing: int = Field(..., ge=0)
    read: ReaderLabel | None
    reading_agrees: bool | None

    @model_validator(mode="after")
    def _row_fits_together(self) -> SurveyRow:
        if self.differing > self.checked:
            raise ValueError("more labels differ than were checked")
        answers = [count.answer for count in self.answers]
        if len(set(answers)) != len(answers):
            raise ValueError("an answer is counted twice")
        if self.checked > sum(count.lines for count in self.answers):
            raise ValueError("more sinks checked than the address has")
        if (self.status == Status.SCANNED) != (self.verdict != Verdict.NOT_SCANNED):
            raise ValueError("only an address that was not scanned has the verdict NOT_SCANNED")
        if self.status != Status.SCANNED and (self.name or self.answers or self.behind_proxy):
            raise ValueError("an address that was not scanned has no name and no answers")
        if self.unscanned_implementations and not self.code_not_scanned:
            raise ValueError("an implementation that was not scanned is code that was not scanned")
        if self.code_not_scanned and self.verdict not in (
            Verdict.KEY_ONLY_PATH,
            Verdict.UNDETERMINED,
        ):
            raise ValueError("an address that runs code that was not scanned has no such verdict")
        if (self.status == Status.SCANNED) != (self.read is not None):
            raise ValueError("every scanned address, and no other, has a reading")
        agrees = None if self.read is None else CORRESPONDING_VERDICT[self.read] == self.verdict
        if self.reading_agrees is not agrees:
            raise ValueError("reading_agrees does not match the reading and the verdict")
        if self.key_only is not self._scope_from_the_answers():
            raise ValueError("key_only does not follow from the verdict and the answers")
        return self

    def _scope_from_the_answers(self) -> KeyOnlyScope | None:
        """What ``deployed.survey.key_only_scope`` gives for a record with these answers."""
        if self.verdict != Verdict.KEY_ONLY_PATH:
            return None
        other = any(count.answer in ACCEPTING | UNSETTLED for count in self.answers)
        if other or self.code_not_scanned:
            return KeyOnlyScope.SOME_CHECKS
        return KeyOnlyScope.EVERY_CHECK


class KeyOnlyCounts(StrictAuditModel):
    """The addresses with a key-only path, by how much of their checking it covers.

    Attributes:
        every_check: Addresses where every reached check is key-only.
        some_checks: Addresses where a key-only check stands beside another
            check that is not, or beside an implementation that was not scanned.
    """

    every_check: int = Field(..., ge=0)
    some_checks: int = Field(..., ge=0)


class WebsiteSurvey(StrictAuditModel):
    """Everything the Survey page shows.

    Attributes:
        selection: The selection rule's numbers.
        scanned: Addresses whose source was scanned.
        not_verified: Addresses without verified source.
        not_usable: Addresses whose verified source the scanner cannot use.
        sinks: Sinks found.
        signer_lines: Sinks on a line that checks a signer.
        unreached_lines: Signer lines the deployed contract never reaches.
        verdicts: The count of each verdict, in the order of ``Verdict``.
        key_only: The addresses with a key-only path, split by its scope.
        check: The check of single lines by reading, made on the second run.
        verdict_check: The check of every verdict by reading the whole contract.
        first_run: The first run, kept as history.
        second_run: The second run, kept as history.
        rows: One row for each address, by rank, from the current run.
    """

    selection: SelectionFacts
    scanned: int = Field(..., ge=0)
    not_verified: int = Field(..., ge=0)
    not_usable: int = Field(..., ge=0)
    sinks: int = Field(..., ge=0)
    signer_lines: int = Field(..., ge=0)
    unreached_lines: int = Field(..., ge=0)
    verdicts: list[VerdictCount]
    key_only: KeyOnlyCounts
    check: ReadingCheck
    verdict_check: VerdictCheck
    first_run: FirstRun
    second_run: SecondRun
    rows: list[SurveyRow] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _figures_match_the_rows(self) -> WebsiteSurvey:
        if [row.rank for row in self.rows] != list(range(1, len(self.rows) + 1)):
            raise ValueError("rows must be ranked from 1 without a gap")
        if len({row.address for row in self.rows}) != len(self.rows):
            raise ValueError("an address has two rows")
        if self.selection.addresses != len(self.rows):
            raise ValueError("the selection and the rows differ in how many addresses they hold")
        _check_verdict_list(self.verdicts)
        counted = Counter(row.verdict for row in self.rows)
        if any(count.addresses != counted[count.verdict] for count in self.verdicts):
            raise ValueError("the verdict counts do not match the rows")
        scopes = Counter(row.key_only for row in self.rows)
        if (self.key_only.every_check, self.key_only.some_checks) != (
            scopes[KeyOnlyScope.EVERY_CHECK],
            scopes[KeyOnlyScope.SOME_CHECKS],
        ):
            raise ValueError("the key-only counts do not match the rows")
        statuses = Counter(row.status for row in self.rows)
        stated = (self.scanned, self.not_verified, self.not_usable)
        if stated != (
            statuses[Status.SCANNED],
            statuses[Status.NOT_VERIFIED],
            statuses[Status.NOT_USABLE],
        ):
            raise ValueError("the status counts do not match the rows")
        lines = Counter[SignerSupport]()
        for row in self.rows:
            for count in row.answers:
                lines[count.answer] += count.lines
        if self.sinks != sum(lines.values()):
            raise ValueError("sinks does not match the rows")
        if self.signer_lines != self.sinks - lines[SignerSupport.NOT_APPLICABLE]:
            raise ValueError("signer_lines does not match the rows")
        if self.unreached_lines != lines[SignerSupport.NOT_REACHED]:
            raise ValueError("unreached_lines does not match the rows")
        if self.check.drawn_from + self.check.left_out != self.second_run.signer_lines:
            raise ValueError("the sample was not drawn from the second run's signer lines")
        if self.second_run.signer_lines > self.signer_lines:
            raise ValueError("the second run has more signer lines than the current run")
        if sum(row.checked for row in self.rows) != self.check.labelled + self.first_run.labelled:
            raise ValueError("the rows do not hold every labelled sink")
        differing_now = (self.check.labelled - self.check.agreed_now) + (
            self.first_run.labelled - self.first_run.agreed_now
        )
        if sum(row.differing for row in self.rows) != differing_now:
            raise ValueError("the rows do not hold every label the current run differs from")
        read = [row for row in self.rows if row.read is not None]
        answered = [row for row in read if row.verdict != Verdict.UNDETERMINED]
        verdicts = self.verdict_check
        if (verdicts.labelled, verdicts.answered, verdicts.answered_agreed) != (
            len(read),
            len(answered),
            sum(1 for row in answered if row.reading_agrees),
        ):
            raise ValueError("the verdict check's counts do not match the rows")
        if [(d.rank, d.read, d.found) for d in verdicts.differences] != [
            (row.rank, row.read, row.verdict) for row in read if not row.reading_agrees
        ]:
            raise ValueError("the verdict check's differences do not match the rows")
        return self


def _check_verdict_list(verdicts: list[VerdictCount]) -> None:
    if [count.verdict for count in verdicts] != list(Verdict):
        raise ValueError("verdicts must hold each verdict once, in order")


def display_name(name: str) -> str:
    """``name`` as the page may show it: printable characters only, and not too long."""
    shown = " ".join(name.split())
    shown = "".join(character if character.isprintable() else "�" for character in shown)
    if len(shown) > MAX_NAME_CHARS:
        return shown[:MAX_NAME_CHARS] + _CUT
    return shown


def interval_low_percent(agreed: int, total: int) -> int:
    """The lower end of an exact 95% interval for ``agreed`` of ``total``, in whole percent.

    The Clopper-Pearson bound: the rate at which seeing ``agreed`` or more of
    ``total`` has a chance of one in forty.
    """
    if total < 1 or not 0 <= agreed <= total:
        raise ValueError("agreed must be between 0 and total, and total at least 1")
    if agreed == 0:
        return 0

    def chance_of_at_least(rate: float) -> float:
        return sum(
            math.comb(total, count) * rate**count * (1 - rate) ** (total - count)
            for count in range(agreed, total + 1)
        )

    low, high = 0.0, 1.0
    for _ in range(60):
        middle = (low + high) / 2
        if chance_of_at_least(middle) < 0.025:
            low = middle
        else:
            high = middle
    return round(low * 100)


def _verdicts_changed(before: Survey, after: Survey) -> int:
    """How many addresses have one verdict in ``before`` and another in ``after``."""
    return sum(
        1
        for earlier, later in zip(before.records, after.records, strict=True)
        if earlier.verdict != later.verdict
    )


def _verdict_counts(survey: Survey) -> list[VerdictCount]:
    return [
        VerdictCount(verdict=verdict, addresses=survey.summary.verdicts.get(verdict, 0))
        for verdict in Verdict
    ]


def _difference(agreement: Agreement) -> list[CheckDifference]:
    return [
        CheckDifference(
            contract=display_name(difference.label.contract),
            line_ref=(
                f"{display_name(difference.label.source.rsplit('/', 1)[-1])}"
                f":{difference.label.line}"
            ),
            expected=difference.label.expected,
            found=difference.found,
        )
        for difference in agreement.differences
    ]


def _row(record: SurveyRecord, checked: int, differing: int, read: ReaderLabel | None) -> SurveyRow:
    answers = Counter(
        sink.signer_support for contract in record.contracts for sink in contract.sinks
    )
    return SurveyRow(
        rank=record.rank,
        address=record.address,
        transactions=record.transactions,
        name=display_name(record.contracts[-1].name) if record.contracts else "",
        behind_proxy=len(record.contracts) > 1,
        unscanned_implementations=len(record.unscanned),
        code_not_scanned=record.code_not_scanned,
        status=record.status,
        verdict=record.verdict,
        key_only=record.key_only_scope,
        answers=[
            AnswerCount(answer=answer, lines=answers[answer])
            for answer in SignerSupport
            if answers[answer]
        ],
        checked=checked,
        differing=differing,
        read=read,
        reading_agrees=None if read is None else CORRESPONDING_VERDICT[read] == record.verdict,
    )


def build_website_survey(
    survey: Survey,
    labels: HandLabels,
    second_survey: Survey,
    first_survey: Survey,
    first_labels: HandLabels,
    verdict_labels: VerdictLabels,
) -> WebsiteSurvey:
    """The page's data, from three runs of the survey and the labels written by reading.

    The survey has been run more often than that. The runs read here are the
    current one and the first two, which the labels were written on.

    Args:
        survey: The current run.
        labels: The labels of the sample drawn for the second run.
        second_survey: The second run, which both checks by reading were made on.
        first_survey: The first run.
        first_labels: The labels of the sample drawn for the first run.
        verdict_labels: The labels of every scanned address.

    Raises:
        SurveyCheckError: The runs are not of the same addresses, a label names
            a sink a survey does not hold, or the verdict labels are not for a
            survey's scanned addresses.
    """
    addresses = [record.address for record in survey.records]
    for earlier in (second_survey, first_survey):
        if [record.address for record in earlier.records] != addresses:
            raise SurveyCheckError("the runs are not of the same addresses")
    verdicts = compare_verdicts(verdict_labels, survey)
    verdicts_made = compare_verdicts(verdict_labels, second_survey)
    read = {label.rank: label.expected for label in verdict_labels.labels}
    agreement = compare(labels, second_survey)
    now = compare(labels, survey)
    first_now = compare(first_labels, survey)
    checked = Counter[int]()
    differing = Counter[int]()
    for label in (*labels.labels, *first_labels.labels):
        checked[label.rank] += 1
    for difference in (*now.differences, *first_now.differences):
        differing[difference.label.rank] += 1
    selection = survey.selection
    statuses = survey.summary.statuses
    reader = labels.second_reader
    return WebsiteSurvey(
        selection=SelectionFacts(
            chain_id=selection.chain_id,
            first_block=selection.first_block,
            last_block=selection.last_block,
            step=selection.step,
            blocks_sampled=selection.blocks_sampled,
            transactions_counted=selection.transactions_counted,
            addresses=len(selection.entries),
            skipped_without_code=selection.skipped_without_code,
            skipped_delegations=selection.skipped_delegations,
        ),
        scanned=statuses.get(Status.SCANNED, 0),
        not_verified=statuses.get(Status.NOT_VERIFIED, 0),
        not_usable=statuses.get(Status.NOT_USABLE, 0),
        sinks=survey.summary.sinks,
        signer_lines=len(eligible_positions(survey)),
        unreached_lines=survey.summary.signer_answers.get(SignerSupport.NOT_REACHED, 0),
        verdicts=_verdict_counts(survey),
        key_only=KeyOnlyCounts(
            every_check=sum(
                record.key_only_scope == KeyOnlyScope.EVERY_CHECK for record in survey.records
            ),
            some_checks=sum(
                record.key_only_scope == KeyOnlyScope.SOME_CHECKS for record in survey.records
            ),
        ),
        check=ReadingCheck(
            seed=labels.seed,
            drawn_from=labels.eligible,
            left_out=labels.left_out,
            labelled=agreement.total,
            agreed=agreement.agreed,
            agreed_now=now.agreed,
            interval_low_percent=interval_low_percent(agreement.agreed, agreement.total),
            differences=_difference(agreement),
            second_reader_agreed=reader.agreed if reader is not None else None,
        ),
        verdict_check=VerdictCheck(
            labelled=verdicts.total,
            agreed=verdicts.agreed,
            answered=verdicts.answered,
            answered_agreed=verdicts.answered_agreed,
            readers_agreed=verdict_labels.readers_agreed,
            when_made=VerdictTally(
                agreed=verdicts_made.agreed,
                answered=verdicts_made.answered,
                answered_agreed=verdicts_made.answered_agreed,
            ),
            differences=[
                VerdictDifferenceRow(
                    rank=difference.label.rank,
                    contract=display_name(difference.label.contract),
                    read=difference.label.expected,
                    found=difference.found,
                )
                for difference in verdicts.differences
            ],
        ),
        first_run=FirstRun(
            labelled=first_now.total,
            agreed=compare(first_labels, first_survey).agreed,
            agreed_after_fix=compare(first_labels, second_survey).agreed,
            agreed_now=first_now.agreed,
            verdicts=_verdict_counts(first_survey),
            verdicts_changed=_verdicts_changed(first_survey, second_survey),
        ),
        second_run=SecondRun(
            verdicts=_verdict_counts(second_survey),
            verdicts_changed=_verdicts_changed(second_survey, survey),
            signer_lines=len(eligible_positions(second_survey)),
        ),
        rows=[
            _row(record, checked[record.rank], differing[record.rank], read.get(record.rank))
            for record in survey.records
        ],
    )


def build_committed_website_survey() -> WebsiteSurvey:
    """The page's data, from the files committed under ``evals/survey/``."""
    return build_website_survey(
        load_survey(),
        load_labels(),
        load_survey(SECOND_RESULTS_PATH),
        load_survey(FIRST_RESULTS_PATH),
        load_labels(FIRST_LABELS_PATH),
        load_verdict_labels(VERDICT_LABELS_PATH),
    )


def render_website_survey(survey: WebsiteSurvey) -> str:
    """The data as the file holds it: indented JSON with a final newline."""
    return survey.model_dump_json(indent=2) + "\n"


def write_website_survey(survey: WebsiteSurvey, path: Path = DEFAULT_OUTPUT) -> None:
    """Write the data to the website data directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_website_survey(survey), encoding="utf-8")


def load_website_survey(path: Path = DEFAULT_OUTPUT) -> WebsiteSurvey:
    """Load and validate the published data.

    Raises:
        WebsiteSurveyError: The file is missing or does not fit the schema.
    """
    if not path.is_file():
        raise WebsiteSurveyError(f"website survey not found: {path}")
    try:
        return WebsiteSurvey.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise WebsiteSurveyError(f"invalid website survey {path}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Where to write the survey page's data",
    )
    args = parser.parse_args(argv)
    survey = build_committed_website_survey()
    write_website_survey(survey, args.output)
    print(f"Wrote {args.output}")
    print(f"  {len(survey.rows)} addresses, {survey.scanned} scanned")
    print(
        f"  key-only paths: {survey.key_only.every_check} where every check is key-only, "
        f"{survey.key_only.some_checks} beside other checks"
    )
    check, verdicts = survey.check, survey.verdict_check
    print(
        f"  check by reading: {check.agreed} of {check.labelled} when made, "
        f"{check.agreed_now} of {check.labelled} now"
    )
    print(
        f"  verdicts that agree with a reading: {verdicts.when_made.agreed} of "
        f"{verdicts.labelled} when made, {verdicts.agreed} of {verdicts.labelled} now"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
