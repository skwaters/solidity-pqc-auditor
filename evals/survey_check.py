"""Check a survey's signer answers against labels written by reading the source.

A survey (``deployed.survey``) holds the scanner's answer for every sink it found.
This module draws the sample of sinks to be labelled by hand, holds the labels,
and compares the two.

* ``eligible_positions`` lists every sink on a line that checks a signer: all
  but those the scanner answers ``NOT_APPLICABLE``.
* ``draw_sample`` draws ``SAMPLE_SIZE`` of them with a seed, from a fixed order,
  so the sample can be rebuilt and was not picked by hand. Sinks labelled for an
  earlier run can be left out, so that a later sample is new to the scanner.
* ``compare`` counts the labels the survey agrees with and lists the rest.

The pilot survey was run three times. Each of the first two runs has a sample
of its own, labelled before that run's answers were looked at, and each was
followed by a fix to the scanner. The command prints the comparison of each run
with its own sample, and of each later run with the samples it was not labelled
for. Only a run against its own sample is a measurement.
"""

from __future__ import annotations

import random
import sys
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import Field, field_validator, model_validator

from deployed.survey import Survey, SurveyedContract, SurveySink
from schemas.audit_schema import SignerSupport, StrictAuditModel

SURVEY_DIR = Path(__file__).resolve().parent / "survey"
SELECTION_PATH = SURVEY_DIR / "selection.json"
LABELS_PATH = SURVEY_DIR / "hand_labels.json"
RESULTS_PATH = SURVEY_DIR / "results.json"
FIRST_RUN_DIR = SURVEY_DIR / "first_run"
FIRST_LABELS_PATH = FIRST_RUN_DIR / "hand_labels.json"
FIRST_RESULTS_PATH = FIRST_RUN_DIR / "results.json"
SECOND_RUN_DIR = SURVEY_DIR / "second_run"
SECOND_RESULTS_PATH = SECOND_RUN_DIR / "results.json"
THIRD_RUN_DIR = SURVEY_DIR / "third_run"
THIRD_RESULTS_PATH = THIRD_RUN_DIR / "results.json"
FOURTH_RUN_DIR = SURVEY_DIR / "fourth_run"
FOURTH_RESULTS_PATH = FOURTH_RUN_DIR / "results.json"
"""The run ``LABELS_PATH`` was drawn for. ``RESULTS_PATH`` is the run made after it."""

SAMPLE_SIZE = 25
"""Sinks labelled by hand. Every eligible sink is labelled when there are no more than this."""

MAX_WHY_CHARS = 600

LABEL_VALUES = frozenset(
    {
        SignerSupport.KEY_ONLY,
        SignerSupport.CONTRACT_ONLY,
        SignerSupport.KEY_OR_CONTRACT,
        SignerSupport.CONTRACT_FIXED_LENGTH,
        SignerSupport.NOT_REACHED,
        SignerSupport.CALLEE_DECIDES,
    }
)
"""The answers a label can give."""


SinkKey = tuple[int, str, str, int, str]
"""What tells one sink of a survey from another: rank, address, source, line, pattern."""


class SurveyCheckError(Exception):
    """Raised when labels and a survey cannot be compared."""


class SinkPosition(StrictAuditModel):
    """Where one sink of a survey is.

    Attributes:
        rank: The rank of the surveyed address.
        address: The address of the contract whose source holds the sink: the
            surveyed address itself, or one of its implementations.
        role: Whether that contract is the surveyed address or an implementation.
        contract: The name of that contract.
        source: The name of the source, as the survey stores it.
        line: The line in that source, from 1.
        pattern: The pattern the scanner matched.
    """

    rank: int = Field(..., ge=1)
    address: str = Field(..., pattern=r"^0x[0-9a-f]{40}\z")
    role: str = Field(..., pattern=r"^(contract|implementation)\z")
    contract: str = Field(..., min_length=1)
    source: str = Field(..., min_length=1)
    line: int = Field(..., ge=1)
    pattern: str = Field(..., min_length=1)

    @property
    def key(self) -> SinkKey:
        """What tells one sink of a survey from another, and orders them."""
        return (self.rank, self.address, self.source, self.line, self.pattern)


class HandLabel(SinkPosition):
    """The answer for one sink, written by reading the source.

    Attributes:
        expected: The answer.
        why: The reason, in a sentence or two.
    """

    expected: SignerSupport
    why: str = Field(..., min_length=1, max_length=MAX_WHY_CHARS)

    @field_validator("expected")
    @classmethod
    def _expected_is_an_answer_a_label_can_give(cls, value: SignerSupport) -> SignerSupport:
        if value not in LABEL_VALUES:
            raise ValueError("expected must be one of the answers a label can give")
        return value


class SecondReader(StrictAuditModel):
    """How a second reader's labels compared with the first reader's.

    Attributes:
        who: Who the second reader was and what they were given.
        agreed: How many labels the two readers gave alike before any was settled.
        total: How many labels both readers gave.
        settled: How each label the readers gave differently was settled.
    """

    who: str = Field(..., min_length=1)
    agreed: int = Field(..., ge=0)
    total: int = Field(..., ge=1)
    settled: str = Field(..., min_length=1)

    @model_validator(mode="after")
    def _agreed_is_no_more_than_total(self) -> SecondReader:
        if self.agreed > self.total:
            raise ValueError("more labels agreed than were given")
        return self


class HandLabels(StrictAuditModel):
    """The labels for one survey.

    Attributes:
        question: The question each label answers.
        eligible: How many sinks the sample was drawn from.
        left_out: How many eligible sinks were kept out of the draw because an
            earlier run had labelled them. They are not counted in ``eligible``.
        seed: The seed the sample was drawn with.
        seen_before_labelling: What of the survey's results had been seen when the
            labels were written.
        second_reader: How a second reader's labels compared with these before
            any label was settled. Absent when nobody else labelled the sample.
        labels: The labels, in the order of ``SinkPosition.key``.
    """

    question: str = Field(..., min_length=1)
    eligible: int = Field(..., ge=1)
    left_out: int = Field(0, ge=0)
    seed: int = Field(..., ge=0)
    seen_before_labelling: str = Field(..., min_length=1)
    second_reader: SecondReader | None = None
    labels: list[HandLabel] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _labels_are_distinct_and_in_order(self) -> HandLabels:
        keys = [label.key for label in self.labels]
        if len(set(keys)) != len(keys):
            raise ValueError("a sink is labelled twice")
        if keys != sorted(keys):
            raise ValueError("labels must be in the order of their positions")
        if len(keys) > self.eligible:
            raise ValueError("more labels than eligible sinks")
        if self.second_reader is not None and self.second_reader.total != len(keys):
            raise ValueError("the second reader must have labelled every sink")
        return self


def _position(rank: int, contract: SurveyedContract, sink: SurveySink) -> SinkPosition:
    return SinkPosition(
        rank=rank,
        address=contract.address,
        role=contract.role,
        contract=contract.name,
        source=sink.source,
        line=sink.line,
        pattern=sink.pattern,
    )


def eligible_positions(survey: Survey) -> list[SinkPosition]:
    """Every sink on a line that checks a signer, in the order of ``SinkPosition.key``."""
    positions = [
        _position(record.rank, contract, sink)
        for record in survey.records
        for contract in record.contracts
        for sink in contract.sinks
        if sink.signer_support != SignerSupport.NOT_APPLICABLE
    ]
    return sorted(positions, key=lambda position: position.key)


def draw_sample(
    survey: Survey,
    seed: int,
    size: int = SAMPLE_SIZE,
    left_out: Collection[SinkKey] = (),
) -> list[SinkPosition]:
    """The sinks to label: all eligible ones, or ``size`` of them drawn with ``seed``.

    A sink whose key is in ``left_out`` is never drawn.
    """
    skipped = frozenset(left_out)
    eligible = [position for position in eligible_positions(survey) if position.key not in skipped]
    if len(eligible) <= size:
        return eligible
    drawn = random.Random(seed).sample(eligible, size)
    return sorted(drawn, key=lambda position: position.key)


@dataclass(frozen=True)
class Difference:
    """A label the survey does not agree with.

    Attributes:
        label: The label.
        found: The scanner's answer for the same sink.
        note: The scanner's sentence on how it reached that answer.
    """

    label: HandLabel
    found: SignerSupport
    note: str


@dataclass(frozen=True)
class Agreement:
    """How a survey compares with its labels.

    Attributes:
        total: How many sinks are labelled.
        differences: The labels the survey does not agree with.
    """

    total: int
    differences: tuple[Difference, ...]

    @property
    def agreed(self) -> int:
        return self.total - len(self.differences)


def compare(labels: HandLabels, survey: Survey) -> Agreement:
    """Compare each label with the survey's answer for the same sink.

    Raises:
        SurveyCheckError: A label names a sink the survey does not hold.
    """
    answers: dict[SinkKey, SurveySink] = {}
    for record in survey.records:
        for contract in record.contracts:
            for sink in contract.sinks:
                answers[_position(record.rank, contract, sink).key] = sink
    differences: list[Difference] = []
    for label in labels.labels:
        answer = answers.get(label.key)
        if answer is None:
            raise SurveyCheckError(
                f"the survey holds no sink at rank {label.rank}, line {label.line} of a source"
            )
        if answer.signer_support != label.expected:
            differences.append(
                Difference(label=label, found=answer.signer_support, note=answer.note)
            )
    return Agreement(total=len(labels.labels), differences=tuple(differences))


def load_labels(path: Path = LABELS_PATH) -> HandLabels:
    """Read a labels file."""
    return HandLabels.model_validate_json(path.read_text(encoding="utf-8"))


def load_survey(path: Path = RESULTS_PATH) -> Survey:
    """Read a survey file."""
    return Survey.model_validate_json(path.read_text(encoding="utf-8"))


def format_agreement(agreement: Agreement) -> str:
    """The comparison as text: the count, then one line per difference."""
    lines = [f"agreement: {agreement.agreed} of {agreement.total}"]
    for difference in agreement.differences:
        label = difference.label
        lines.append(
            f"  rank {label.rank} {label.contract} {label.source}:{label.line} "
            f"label {label.expected.value}, scanner {difference.found.value}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Print the comparisons for the committed pilot survey. Returns the exit code."""
    del argv
    labels, first_labels = load_labels(), load_labels(FIRST_LABELS_PATH)
    second, third = load_survey(SECOND_RESULTS_PATH), load_survey(THIRD_RESULTS_PATH)
    fourth, current = load_survey(FOURTH_RESULTS_PATH), load_survey()
    parts = (
        ("First run, its own sample", compare(first_labels, load_survey(FIRST_RESULTS_PATH))),
        ("Second run, a fresh sample", compare(labels, second)),
        ("Second run, the first run's sample", compare(first_labels, second)),
        ("Third run, the second run's sample", compare(labels, third)),
        ("Third run, the first run's sample", compare(first_labels, third)),
        ("Fourth run, the second run's sample", compare(labels, fourth)),
        ("Fourth run, the first run's sample", compare(first_labels, fourth)),
        ("Current run, the second run's sample", compare(labels, current)),
        ("Current run, the first run's sample", compare(first_labels, current)),
    )
    print("\n".join(f"{title}\n{format_agreement(agreement)}" for title, agreement in parts))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
