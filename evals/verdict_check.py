"""Check a survey's verdicts against labels written by reading each contract.

``evals.survey_check`` checks single lines. This module checks the verdict of a
whole address: two readers answered one question for every scanned address from
its verified source, and the labels file holds both answers and the label they
come to.

A reader has two answers the scanner has no verdict for. ``FORWARDED_ONLY`` (the
contract hands the signature to another contract) and ``SOURCE_MISSING`` (a
proxy whose implementation has no source) both correspond to the scanner's
``UNDETERMINED``: the scanner is right to say it cannot tell.

The labels were first compared with the pilot survey's second run. The scanner
was changed after that with the result known, so only that comparison is of
verdicts given before the labels were seen. The command prints it, and then the
comparison with the current run.
"""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, ValidationError, field_validator, model_validator  # noqa: E402

from deployed.survey import Status, Survey, Verdict  # noqa: E402
from evals.survey_check import (  # noqa: E402
    SECOND_RESULTS_PATH,
    SURVEY_DIR,
    SurveyCheckError,
    load_survey,
)
from schemas.audit_schema import StrictAuditModel  # noqa: E402

VERDICT_LABELS_PATH = SURVEY_DIR / "verdict_labels.json"

MAX_NOTE_CHARS = 800
MAX_SOURCE_CHARS = 300
MAX_LINES = 16
"""The most lines one label names."""

_ADDRESS = r"^0x[0-9a-f]{40}\z"
_CONTRACT_NAME = r"^[A-Za-z_$][A-Za-z0-9_$]{0,255}\z"


class ReaderLabel(StrEnum):
    """What a reader can answer for one address, in order of precedence."""

    KEY_ONLY_PATH = "KEY_ONLY_PATH"
    FORWARDED_ONLY = "FORWARDED_ONLY"
    CONTRACT_SIGNERS_ACCEPTED = "CONTRACT_SIGNERS_ACCEPTED"
    NO_SIGNATURE_CHECK = "NO_SIGNATURE_CHECK"
    SOURCE_MISSING = "SOURCE_MISSING"


class CheckKind(StrEnum):
    """What a line a label rests on does with a signature."""

    KEY_ONLY = "KEY_ONLY"
    CONTRACT = "CONTRACT"
    EITHER = "EITHER"
    FORWARDED = "FORWARDED"


CORRESPONDING_VERDICT: dict[ReaderLabel, Verdict] = {
    ReaderLabel.KEY_ONLY_PATH: Verdict.KEY_ONLY_PATH,
    ReaderLabel.FORWARDED_ONLY: Verdict.UNDETERMINED,
    ReaderLabel.CONTRACT_SIGNERS_ACCEPTED: Verdict.CONTRACT_SIGNERS_ACCEPTED,
    ReaderLabel.NO_SIGNATURE_CHECK: Verdict.NO_SIGNATURE_CHECK,
    ReaderLabel.SOURCE_MISSING: Verdict.UNDETERMINED,
}
"""The scanner's verdict that agrees with each label."""

WITHOUT_LINES = frozenset({ReaderLabel.NO_SIGNATURE_CHECK, ReaderLabel.SOURCE_MISSING})
"""Labels that rest on the absence of a check, so name no line."""


def _is_plain(text: str) -> bool:
    return text.isprintable()


class CheckLine(StrictAuditModel):
    """One line a label rests on.

    Attributes:
        source: The source's name, as the survey publishes it.
        line: The 1-based line.
        kind: What the line does with a signature.
    """

    source: str = Field(..., min_length=1, max_length=MAX_SOURCE_CHARS)
    line: int = Field(..., ge=1)
    kind: CheckKind

    @field_validator("source")
    @classmethod
    def _source_is_plain(cls, value: str) -> str:
        if not _is_plain(value):
            raise ValueError("source must be printable")
        return value


class VerdictLabel(StrictAuditModel):
    """The label for one address.

    Attributes:
        rank: The address's place on the selection.
        address: The address, in lowercase.
        contract: The name of the contract that was read: the implementation's
            when the address is a proxy with one.
        expected: The label.
        reader_a: The first reader's answer.
        reader_b: The second reader's answer.
        settled: How the label was settled when the readers differ; empty when
            they agree.
        lines: The lines the label rests on, by source and line. Empty for a
            label that rests on the absence of a check.
        note: The first reader's note on what the label depends on.
    """

    rank: int = Field(..., ge=1)
    address: str = Field(..., pattern=_ADDRESS)
    contract: str = Field(..., pattern=_CONTRACT_NAME)
    expected: ReaderLabel
    reader_a: ReaderLabel
    reader_b: ReaderLabel
    settled: str = Field(default="", max_length=MAX_NOTE_CHARS)
    lines: list[CheckLine] = Field(default_factory=list, max_length=MAX_LINES)
    note: str = Field(..., min_length=1, max_length=MAX_NOTE_CHARS)

    @field_validator("settled", "note")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if not _is_plain(value):
            raise ValueError("text must be printable")
        return value

    @model_validator(mode="after")
    def _label_fits_the_readers(self) -> VerdictLabel:
        if self.reader_a == self.reader_b:
            if self.expected != self.reader_a:
                raise ValueError("the label must be the answer both readers gave")
            if self.settled:
                raise ValueError("readers who agree leave nothing to settle")
        else:
            if self.expected not in (self.reader_a, self.reader_b):
                raise ValueError("the label must be one of the readers' answers")
            if not self.settled:
                raise ValueError("a difference between the readers must be settled")
        places = [(line.source, line.line) for line in self.lines]
        if places != sorted(set(places)):
            raise ValueError("lines must be in order, each once")
        if (self.expected in WITHOUT_LINES) != (not self.lines):
            raise ValueError("a label names lines unless it rests on the absence of a check")
        return self


class Reader(StrictAuditModel):
    """Who answered, and what they had seen.

    Attributes:
        who: Who the reader is.
        saw: What the reader was given, and what they were not.
    """

    who: str = Field(..., min_length=1, max_length=MAX_NOTE_CHARS)
    saw: str = Field(..., min_length=1, max_length=MAX_NOTE_CHARS)


class VerdictLabels(StrictAuditModel):
    """The labels for every scanned address of a survey.

    Attributes:
        question: The question each reader answered, with its rules.
        readers: The two readers.
        settler: Who settled the addresses on which the readers differ.
        labels: One label for each scanned address, by rank.
    """

    question: str = Field(..., min_length=1)
    readers: list[Reader] = Field(..., min_length=2, max_length=2)
    settler: Reader
    labels: list[VerdictLabel] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _labels_are_in_order(self) -> VerdictLabels:
        ranks = [label.rank for label in self.labels]
        if ranks != sorted(set(ranks)):
            raise ValueError("labels must be in rank order, each rank once")
        if len({label.address for label in self.labels}) != len(self.labels):
            raise ValueError("an address is labelled twice")
        return self

    @property
    def readers_agreed(self) -> int:
        """How many addresses both readers gave the same answer for."""
        return sum(1 for label in self.labels if label.reader_a == label.reader_b)


@dataclass(frozen=True)
class VerdictDifference:
    """A label the survey's verdict does not agree with.

    Attributes:
        label: The label.
        found: The scanner's verdict for the address.
    """

    label: VerdictLabel
    found: Verdict


@dataclass(frozen=True)
class VerdictAgreement:
    """How a survey's verdicts compare with the labels.

    Attributes:
        total: How many addresses are labelled.
        differences: The labels the survey does not agree with.
        answered: How many addresses the scanner gave a verdict other than
            ``UNDETERMINED``.
        answered_agreed: How many of those verdicts agree with the label.
    """

    total: int
    differences: tuple[VerdictDifference, ...]
    answered: int
    answered_agreed: int

    @property
    def agreed(self) -> int:
        """How many labels the survey agrees with."""
        return self.total - len(self.differences)


def compare_verdicts(labels: VerdictLabels, survey: Survey) -> VerdictAgreement:
    """Compare each label with the verdict of the same address.

    Raises:
        SurveyCheckError: The labels are not for exactly the scanned addresses
            of the survey.
    """
    scanned = {record.rank: record for record in survey.records if record.status == Status.SCANNED}
    if {label.rank: label.address for label in labels.labels} != {
        rank: record.address for rank, record in scanned.items()
    }:
        raise SurveyCheckError("the labels are not for the scanned addresses of this survey")
    differences: list[VerdictDifference] = []
    answered = Counter[bool]()
    for label in labels.labels:
        found = scanned[label.rank].verdict
        agrees = CORRESPONDING_VERDICT[label.expected] == found
        if found != Verdict.UNDETERMINED:
            answered[agrees] += 1
        if not agrees:
            differences.append(VerdictDifference(label, found))
    return VerdictAgreement(
        total=len(labels.labels),
        differences=tuple(differences),
        answered=answered[True] + answered[False],
        answered_agreed=answered[True],
    )


def load_verdict_labels(path: Path = VERDICT_LABELS_PATH) -> VerdictLabels:
    """Load and validate a labels file.

    Raises:
        SurveyCheckError: The file is missing or does not fit the schema.
    """
    if not path.is_file():
        raise SurveyCheckError(f"verdict labels not found: {path}")
    try:
        return VerdictLabels.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise SurveyCheckError(f"invalid verdict labels: {path}: {exc}") from exc


def format_verdict_agreement(labels: VerdictLabels, agreement: VerdictAgreement) -> str:
    """The comparison as text: the counts, then one line for each difference."""
    lines = [
        f"Verdicts checked by reading: {agreement.agreed} of {agreement.total} agree",
        f"  where the scanner gave a verdict: {agreement.answered_agreed} of {agreement.answered}",
        f"  the two readers agreed on {labels.readers_agreed} of {agreement.total}",
    ]
    lines.extend(
        f"  rank {difference.label.rank} {difference.label.contract}: "
        f"read {difference.label.expected.value}, scanner {difference.found.value}"
        for difference in agreement.differences
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Print how the verdicts of the second run and of the current run compare with the labels."""
    del argv
    labels = load_verdict_labels()
    runs = (
        ("Second run, the run the labels were first compared with", SECOND_RESULTS_PATH),
        ("Current run", None),
    )
    for title, path in runs:
        survey = load_survey() if path is None else load_survey(path)
        print(f"{title}\n{format_verdict_agreement(labels, compare_verdicts(labels, survey))}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
