#!/usr/bin/env python3
"""Measure the classifiers against hand labels on the golden findings.

``evals/live_eval.py`` checks that an answer fits the schema and quotes the source.
This module asks the other question: is the answer right, and does it depend on
which model was asked?

Each classifier (basic, and the full mode the pipeline uses) is run with each model
answering every finding. One classifier with one model is an arm. A stored run keeps
every answer of every arm, and the scores are worked out from it:

* usage category against ``evals/golden_dataset/expected_usage.json``;
* migration difficulty against the same file, where the model decides it and where the
  scanner settles it. A run is split by the rule the scanner had when it was made: the
  stored runs by the signer answer alone, a run from ``SETTLED_BY_KIND_FROM`` on also by
  the kind of line where no signer is checked;
* the same for the answers of the model the router would have chosen;
* on how many findings the two models of a mode give the same answer.

Print the scores of the stored runs (no call is made):

    python evals/classification_accuracy.py

Make a run. It is metered, so it needs both switches and stops at a budget:

    PQC_LIVE_LLM_EVAL=1 python evals/classification_accuracy.py --live \\
        --output evals/classification/next_run.json --budget-usd 0.50

Only repository-relative paths and the fixtures' source text are sent to the model.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import re
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, ValidationError, field_validator, model_validator  # noqa: E402

from evals.live_eval import (  # noqa: E402
    DEFAULT_DATASET,
    GoldenFile,
    LiveEvalError,
    golden_files,
    require_live_eval_ready,
)
from llm.classifier import (  # noqa: E402
    ClassificationError,
    Completion,
    LLMCompletionClient,
    ModelRouterConfig,
    OpenAICompatibleClient,
    SinkMatch,
    build_classification_prompt,
    describe_classification_task,
    map_matched_pattern_to_primitive,
    select_model,
)
from llm.context_tools import ContextToolError  # noqa: E402
from llm.corpus_classifier import (  # noqa: E402
    MAX_REASON_CHARS,
    MAX_TEXT_CHARS,
    LocalPathError,
    PathGuardTransport,
    clean_model_text,
    is_plain_text,
    short_reason,
)
from llm.full_classifier import classify_sink_for_full_mode  # noqa: E402
from llm.guarded_classifier import classify_sink_with_guardrails  # noqa: E402
from llm.metered import (  # noqa: E402
    MAX_BUDGET_USD,
    PRICES,
    BudgetExceededError,
    CompletionTransport,
    MeteredClient,
    UnpricedModelError,
    prompt_token_ceiling,
    validate_budget,
)
from scanner.citation_guardrails import CitationGuardrailError  # noqa: E402
from schemas.audit_schema import (  # noqa: E402
    CryptographicFinding,
    MigrationDifficulty,
    StrictAuditModel,
    UsageCategory,
    settled_difficulty,
    signer_fields,
)

LABELS_PATH = DEFAULT_DATASET / "expected_usage.json"
RUNS_DIR = ROOT / "evals" / "classification"
FIRST_RUN_PATH = RUNS_DIR / "first_run.json"
SECOND_RUN_PATH = RUNS_DIR / "second_run.json"
THIRD_RUN_PATH = RUNS_DIR / "third_run.json"
STORED_RUNS: tuple[tuple[str, Path], ...] = (
    ("first run", FIRST_RUN_PATH),
    ("second run", SECOND_RUN_PATH),
    ("third run", THIRD_RUN_PATH),
)

DEFAULT_ACCURACY_BUDGET_USD = 0.50
# From this day the scanner also settles the difficulty of a line where no signer is
# checked, by the kind of line. A run made before it is scored by the signer answer alone,
# which is the rule its answers were made under.
SETTLED_BY_KIND_FROM = "2026-12-27"
MAX_FINDINGS = 500
MAX_ARMS = 8
MAX_CALLS = 100_000
MAX_TOKENS = 100_000_000
MAX_LINE_NUMBER = 1_000_000
MAX_PATTERN_CHARS = 60
MAX_LABEL_REASON_CHARS = 400
MAX_ALSO_ACCEPTED = len(UsageCategory) - 1
MAX_DIFFICULTY_ALSO_ACCEPTED = len(MigrationDifficulty) - 1

_FILE_PATTERN = r"^[A-Za-z0-9_]{1,60}\.sol$"
_MODEL_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")

FindingKey = tuple[str, int, str]


class AccuracyError(Exception):
    """Raised when labels or a stored run cannot be read, or do not fit each other."""


class Mode(StrEnum):
    """Which classifier answered.

    * ``BASIC``: one prompt with the lines around the finding.
    * ``FULL``: the mode the pipeline and the stored classifications use. The model may
      ask to see the enclosing function or nearby declarations before it answers.
    """

    BASIC = "basic"
    FULL = "full"


def _iso_date(value: str) -> str:
    if not _ISO_DATE.fullmatch(value):
        raise ValueError("a date is written YYYY-MM-DD")
    date.fromisoformat(value)
    return value


class _Located(StrictAuditModel):
    """The three fields that name one golden finding."""

    file: str = Field(..., pattern=_FILE_PATTERN)
    line_number: int = Field(..., ge=1, le=MAX_LINE_NUMBER)
    matched_pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_CHARS)

    @field_validator("matched_pattern")
    @classmethod
    def _pattern_is_plain(cls, value: str) -> str:
        if not is_plain_text(value):
            raise ValueError("matched_pattern must be one plain line")
        return value

    @property
    def key(self) -> FindingKey:
        """Return what tells this finding from every other."""
        return (self.file, self.line_number, self.matched_pattern)


# --- Labels ------------------------------------------------------------------------------


class UsageLabel(_Located):
    """What a reader says one golden finding is used for, and how far its migration reaches."""

    usage_category: UsageCategory
    also_accepted: list[UsageCategory] = Field(default_factory=list, max_length=MAX_ALSO_ACCEPTED)
    reason: str = Field(..., min_length=1, max_length=MAX_LABEL_REASON_CHARS)
    migration_difficulty: MigrationDifficulty
    difficulty_also_accepted: list[MigrationDifficulty] = Field(
        default_factory=list, max_length=MAX_DIFFICULTY_ALSO_ACCEPTED
    )
    difficulty_reason: str = Field(..., min_length=1, max_length=MAX_LABEL_REASON_CHARS)

    @field_validator("reason", "difficulty_reason")
    @classmethod
    def _reason_is_plain(cls, value: str) -> str:
        if not is_plain_text(value):
            raise ValueError("a reason must be one plain line")
        return value

    @model_validator(mode="after")
    def _accepted_adds_to_the_label(self) -> UsageLabel:
        if len(set(self.also_accepted)) != len(self.also_accepted):
            raise ValueError("also_accepted names a category twice")
        if self.usage_category in self.also_accepted:
            raise ValueError("also_accepted repeats the label")
        if len(set(self.difficulty_also_accepted)) != len(self.difficulty_also_accepted):
            raise ValueError("difficulty_also_accepted names a difficulty twice")
        if self.migration_difficulty in self.difficulty_also_accepted:
            raise ValueError("difficulty_also_accepted repeats the label")
        return self

    def accepts(self, category: UsageCategory) -> bool:
        """Return whether ``category`` is the label or a category accepted beside it."""
        return category is self.usage_category or category in self.also_accepted

    def accepts_difficulty(self, difficulty: MigrationDifficulty) -> bool:
        """Return whether ``difficulty`` is the label or a difficulty accepted beside it."""
        return (
            difficulty is self.migration_difficulty or difficulty in self.difficulty_also_accepted
        )


class UsageLabels(StrictAuditModel):
    """The hand labels of the golden findings.

    ``blind`` says whether the usage labels were written before any model answer for
    these findings had been seen. ``difficulty_blind`` says whether the difficulty labels
    were written before any answer given under the definition of difficulty had been seen.
    """

    labelled_on: str
    blind: bool
    difficulty_blind: bool
    labels: list[UsageLabel] = Field(..., min_length=1, max_length=MAX_FINDINGS)

    @field_validator("labelled_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        return _iso_date(value)

    @model_validator(mode="after")
    def _labels_are_distinct_and_in_order(self) -> UsageLabels:
        keys = [label.key for label in self.labels]
        if len(set(keys)) != len(keys):
            raise ValueError("a finding is labelled twice")
        if keys != sorted(keys):
            raise ValueError("labels must be in order of file, line and pattern")
        return self

    def by_key(self) -> dict[FindingKey, UsageLabel]:
        """Return the labels by the finding each names."""
        return {label.key: label for label in self.labels}


def _read_reason(error: BaseException) -> str:
    """Return why a file could not be read, without the path the system reports."""
    if isinstance(error, OSError):
        return "the file cannot be read"
    return short_reason(error)


def sink_key(sink: SinkMatch) -> FindingKey:
    """Return the key of a golden sink: its file name, line and pattern."""
    return (
        Path(str(sink["file_path"])).name,
        int(sink["line_number"]),
        str(sink["matched_pattern"]),
    )


def golden_keys(files: Sequence[GoldenFile]) -> list[FindingKey]:
    """Return the key of every golden finding, in the order they are asked about."""
    return [sink_key(sink) for file in files for sink in file.sinks]


def load_labels(path: Path = LABELS_PATH) -> UsageLabels:
    """Load the label file.

    Raises:
        AccuracyError: The file is missing or not valid.
    """
    try:
        return UsageLabels.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AccuracyError(f"invalid usage labels: {_read_reason(exc)}") from exc


def check_labels_cover(labels: UsageLabels, keys: Sequence[FindingKey]) -> None:
    """Refuse labels that do not name exactly the findings in ``keys``.

    Raises:
        AccuracyError: A finding has no label, or a label has no finding.
    """
    labelled = set(labels.by_key())
    wanted = set(keys)
    if len(wanted) != len(keys):
        raise AccuracyError("two findings have the same file, line and pattern")
    if labelled != wanted:
        missing = len(wanted - labelled)
        extra = len(labelled - wanted)
        raise AccuracyError(
            f"labels do not cover the findings: {missing} without a label, "
            f"{extra} labels without a finding"
        )


def settled_by_scanner(
    files: Sequence[GoldenFile], *, by_kind: bool = False
) -> dict[FindingKey, MigrationDifficulty]:
    """Return the difficulty the scanner settles, for each finding it settles.

    The signer answer alone is used unless ``by_kind`` is set. With it, a line where no
    signer is checked is settled by the kind of line as well, as the classifiers do now.
    """
    settled: dict[FindingKey, MigrationDifficulty] = {}
    for file in files:
        for sink in file.sinks:
            primitive = (
                map_matched_pattern_to_primitive(str(sink["matched_pattern"])) if by_kind else None
            )
            difficulty = settled_difficulty(signer_fields(sink)["signer_support"], primitive)
            if difficulty is not None:
                settled[sink_key(sink)] = difficulty
    return settled


def made_by_kind(run_on: str) -> bool:
    """Return whether a run of this day was made with the kind of line settling a difficulty."""
    return _iso_date(run_on) >= SETTLED_BY_KIND_FROM


def settled_for_run(
    run_on: str, files: Sequence[GoldenFile]
) -> dict[FindingKey, MigrationDifficulty]:
    """Return what the scanner settled when a run of this day was made."""
    return settled_by_scanner(files, by_kind=made_by_kind(run_on))


def check_labels_fit_scanner(
    labels: UsageLabels, settled: Mapping[FindingKey, MigrationDifficulty]
) -> None:
    """Refuse a difficulty label that differs from what the scanner settles for its finding.

    Where the scanner settles the difficulty, the label is that value and accepts no other:
    there is nothing for a reader to judge.

    Raises:
        AccuracyError: A label names or accepts another difficulty than the settled one.
    """
    by_key = labels.by_key()
    for key, difficulty in settled.items():
        label = by_key.get(key)
        if label is None:
            continue
        if label.migration_difficulty is not difficulty or label.difficulty_also_accepted:
            raise AccuracyError(
                f"{key[0]} line {key[1]}: the scanner settles {difficulty.value}, and the "
                "label must be that value alone"
            )


# --- A stored run ------------------------------------------------------------------------


class Answer(_Located):
    """What one arm said about one finding, or why it gave no answer.

    ``routed`` is whether the router would have sent this finding to this arm's model.
    """

    routed: bool
    usage_category: UsageCategory | None = None
    migration_difficulty: MigrationDifficulty | None = None
    rationale: str = Field(default="", max_length=MAX_TEXT_CHARS)
    migration_guidance: str = Field(default="", max_length=MAX_TEXT_CHARS)
    failure: str = Field(default="", max_length=MAX_REASON_CHARS)

    @field_validator("rationale", "migration_guidance", "failure")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if value and not is_plain_text(value):
            raise ValueError("stored text must be one plain line")
        return value

    @model_validator(mode="after")
    def _is_an_answer_or_a_failure(self) -> Answer:
        answered = self.usage_category is not None and self.migration_difficulty is not None
        empty = self.usage_category is None and self.migration_difficulty is None
        if answered and self.failure:
            raise ValueError("an answer carries no failure")
        if not answered and not (empty and self.failure):
            raise ValueError("a failure carries a reason and no answer")
        if not answered and (self.rationale or self.migration_guidance):
            raise ValueError("a failure carries no model text")
        return self

    @property
    def classified(self) -> bool:
        """Return whether the arm gave an answer for this finding."""
        return self.usage_category is not None


class Arm(StrictAuditModel):
    """One classifier with one model answering every finding."""

    mode: Mode
    model: str = Field(..., pattern=_MODEL_PATTERN)
    calls: int = Field(..., ge=0, le=MAX_CALLS)
    prompt_tokens: int = Field(..., ge=0, le=MAX_TOKENS)
    completion_tokens: int = Field(..., ge=0, le=MAX_TOKENS)
    cost_usd: float = Field(..., ge=0, le=MAX_BUDGET_USD)
    answers: list[Answer] = Field(..., min_length=1, max_length=MAX_FINDINGS)

    @model_validator(mode="after")
    def _answers_are_distinct(self) -> Arm:
        keys = [answer.key for answer in self.answers]
        if len(set(keys)) != len(keys):
            raise ValueError("an arm answers a finding twice")
        return self

    def keys(self) -> list[FindingKey]:
        """Return the findings this arm was asked about, in order."""
        return [answer.key for answer in self.answers]


class AccuracyRun(StrictAuditModel):
    """Every answer of every arm of one run.

    ``prompts_sha256`` names the prompts the run was made with, so a run made before
    the prompts changed can be told from one made after.
    """

    run_on: str
    prompts_sha256: str = Field(..., pattern=_SHA256_PATTERN)
    arms: list[Arm] = Field(..., min_length=1, max_length=MAX_ARMS)

    @field_validator("run_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        return _iso_date(value)

    @model_validator(mode="after")
    def _arms_fit_each_other(self) -> AccuracyRun:
        names = [(arm.mode, arm.model) for arm in self.arms]
        if len(set(names)) != len(names):
            raise ValueError("a mode and model are run twice")
        first = self.arms[0].keys()
        for arm in self.arms[1:]:
            if arm.keys() != first:
                raise ValueError("every arm must answer the same findings in the same order")
        for mode in {arm.mode for arm in self.arms}:
            routed: list[FindingKey] = [
                answer.key for arm in self.arms_of(mode) for answer in arm.answers if answer.routed
            ]
            if sorted(routed) != sorted(first):
                raise ValueError("in each mode, each finding is routed to exactly one model")
        return self

    def arms_of(self, mode: Mode) -> list[Arm]:
        """Return the arms of one mode, in stored order."""
        return [arm for arm in self.arms if arm.mode is mode]

    def modes(self) -> list[Mode]:
        """Return the modes of this run, in the order of ``Mode``."""
        present = {arm.mode for arm in self.arms}
        return [mode for mode in Mode if mode in present]

    def keys(self) -> list[FindingKey]:
        """Return the findings every arm was asked about, in order."""
        return self.arms[0].keys()

    @property
    def cost_usd(self) -> float:
        """Return what the whole run cost."""
        return sum(arm.cost_usd for arm in self.arms)

    @property
    def calls(self) -> int:
        """Return how many calls the whole run made."""
        return sum(arm.calls for arm in self.arms)


def render_run(run: AccuracyRun) -> str:
    """Return the stored form of a run."""
    return run.model_dump_json(indent=2) + "\n"


def load_run(path: Path) -> AccuracyRun:
    """Load a stored run.

    Raises:
        AccuracyError: The file is missing or not valid.
    """
    try:
        return AccuracyRun.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AccuracyError(f"invalid stored run {path.name}: {_read_reason(exc)}") from exc


def prompts_digest() -> str:
    """Return a SHA-256 that changes when the wording of either classifier's prompt does."""
    sample: SinkMatch = {
        "file_path": "Sample.sol",
        "line_number": 1,
        "matched_pattern": "ecrecover",
        "sink_line": "ecrecover(h, v, r, s);",
        "context_window": "ecrecover(h, v, r, s);",
    }
    text = describe_classification_task() + "\x00" + build_classification_prompt(sample)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- Scores ------------------------------------------------------------------------------


@dataclass(frozen=True)
class UsageScore:
    """How many answers name the labelled usage category."""

    findings: int
    classified: int
    exact: int
    accepted: int


@dataclass(frozen=True)
class DifficultyScore:
    """How many answers name the labelled migration difficulty, over some of the findings."""

    findings: int
    classified: int
    exact: int
    accepted: int


@dataclass(frozen=True)
class Agreement:
    """On how many findings two arms of one mode give the same answer."""

    findings: int
    both_classified: int
    same_usage: int
    same_difficulty: int


def score_usage(answers: Sequence[Answer], labels: UsageLabels) -> UsageScore:
    """Score answers against the labels.

    ``exact`` counts an answer that names the label. ``accepted`` also counts an answer
    that names a category the label accepts beside it.

    Raises:
        AccuracyError: The answers and the labels are not of the same findings.
    """
    check_labels_cover(labels, [answer.key for answer in answers])
    by_key = labels.by_key()
    exact = 0
    accepted = 0
    classified = 0
    for answer in answers:
        if answer.usage_category is None:
            continue
        classified += 1
        label = by_key[answer.key]
        if answer.usage_category is label.usage_category:
            exact += 1
        if label.accepts(answer.usage_category):
            accepted += 1
    return UsageScore(findings=len(answers), classified=classified, exact=exact, accepted=accepted)


def score_difficulty(
    answers: Sequence[Answer],
    labels: UsageLabels,
    *,
    only: Collection[FindingKey] | None = None,
) -> DifficultyScore:
    """Score the difficulty of the answers against the labels.

    ``only`` keeps the findings to score, such as the ones where the model decides the
    difficulty. Left out, every finding is scored.

    Raises:
        AccuracyError: The answers and the labels are not of the same findings.
    """
    check_labels_cover(labels, [answer.key for answer in answers])
    by_key = labels.by_key()
    findings = 0
    classified = 0
    exact = 0
    accepted = 0
    for answer in answers:
        if only is not None and answer.key not in only:
            continue
        findings += 1
        if answer.migration_difficulty is None:
            continue
        classified += 1
        label = by_key[answer.key]
        if answer.migration_difficulty is label.migration_difficulty:
            exact += 1
        if label.accepts_difficulty(answer.migration_difficulty):
            accepted += 1
    return DifficultyScore(findings=findings, classified=classified, exact=exact, accepted=accepted)


def routed_answers(run: AccuracyRun, mode: Mode) -> list[Answer]:
    """Return, for each finding, the answer of the model the router would have chosen.

    Raises:
        AccuracyError: The run has no arm of this mode.
    """
    arms = run.arms_of(mode)
    if not arms:
        raise AccuracyError(f"the run has no {mode.value} arm")
    chosen = {answer.key: answer for arm in arms for answer in arm.answers if answer.routed}
    return [chosen[key] for key in run.keys()]


def agreement(first: Arm, second: Arm, *, only: Collection[FindingKey] | None = None) -> Agreement:
    """Count the findings on which two arms give the same answer.

    ``only`` keeps the findings to count. Left out, every finding is counted.

    Raises:
        AccuracyError: The arms are not of the same findings.
    """
    if first.keys() != second.keys():
        raise AccuracyError("the two arms do not answer the same findings")
    findings = 0
    both = 0
    same_usage = 0
    same_difficulty = 0
    for one, other in zip(first.answers, second.answers, strict=True):
        if only is not None and one.key not in only:
            continue
        findings += 1
        if not (one.classified and other.classified):
            continue
        both += 1
        same_usage += one.usage_category is other.usage_category
        same_difficulty += one.migration_difficulty is other.migration_difficulty
    return Agreement(
        findings=findings,
        both_classified=both,
        same_usage=same_usage,
        same_difficulty=same_difficulty,
    )


def mode_agreement(
    run: AccuracyRun, mode: Mode, *, only: Collection[FindingKey] | None = None
) -> Agreement:
    """Return the agreement of the two arms of ``mode``, over every finding or over ``only``.

    Raises:
        AccuracyError: The mode does not have exactly two arms.
    """
    arms = run.arms_of(mode)
    if len(arms) != 2:
        raise AccuracyError(f"agreement needs two {mode.value} arms, and the run has {len(arms)}")
    return agreement(arms[0], arms[1], only=only)


def difficulty_counts(answers: Sequence[Answer]) -> dict[MigrationDifficulty, int]:
    """Return how many answers give each migration difficulty, every value included."""
    counts = dict.fromkeys(MigrationDifficulty, 0)
    for answer in answers:
        if answer.migration_difficulty is not None:
            counts[answer.migration_difficulty] += 1
    return counts


def format_scores(
    run: AccuracyRun,
    labels: UsageLabels,
    settled: Mapping[FindingKey, MigrationDifficulty],
) -> str:
    """Return the scores of a run as lines of text.

    ``settled`` holds the findings whose difficulty the scanner settles. Difficulty is
    scored apart for those and for the rest, where the model decides.
    """
    by_scanner = set(settled)
    by_model = set(run.keys()) - by_scanner
    lines = [f"run of {run.run_on}: {run.calls} calls, ${run.cost_usd:.4f}"]
    if run.prompts_sha256 != prompts_digest():
        lines.append("  the prompts have changed since this run was made")
    for arm in run.arms:
        lines.append(f"  {arm.mode.value} mode, {arm.model}: {_score_text(arm.answers, labels)}")
        lines.append("    " + _difficulty_text(arm.answers, labels, by_model, by_scanner))
    for mode in run.modes():
        routed = routed_answers(run, mode)
        lines.append(f"  {mode.value} mode, as routed: {_score_text(routed, labels)}")
        lines.append("    " + _difficulty_text(routed, labels, by_model, by_scanner))
        if len(run.arms_of(mode)) == 2:
            same = mode_agreement(run, mode)
            decided = mode_agreement(run, mode, only=by_model)
            lines.append(
                f"  {mode.value} mode, the two models: same usage on {same.same_usage} of "
                f"{same.both_classified}, same difficulty on {same.same_difficulty} of "
                f"{same.both_classified}, and on {decided.same_difficulty} of "
                f"{decided.both_classified} where the model decides"
            )
    return "\n".join(lines)


def _score_text(answers: Sequence[Answer], labels: UsageLabels) -> str:
    score = score_usage(answers, labels)
    spread = ", ".join(
        f"{name.value} {count}" for name, count in difficulty_counts(answers).items()
    )
    return (
        f"usage {score.exact} of {score.findings} ({score.accepted} counting accepted), "
        f"{score.classified} classified; difficulty {spread}"
    )


def _difficulty_text(
    answers: Sequence[Answer],
    labels: UsageLabels,
    by_model: Collection[FindingKey],
    by_scanner: Collection[FindingKey],
) -> str:
    decided = score_difficulty(answers, labels, only=by_model)
    fixed = score_difficulty(answers, labels, only=by_scanner)
    return (
        f"difficulty matches the label on {decided.exact} of {decided.findings} where the "
        f"model decides ({decided.accepted} counting accepted), and on {fixed.exact} of "
        f"{fixed.findings} where the scanner settles it"
    )


# --- Making a run ------------------------------------------------------------------------


def _base_directory(file: GoldenFile) -> Path:
    """Return the directory a fixture's prompt path is relative to."""
    name = Path(str(file.sinks[0]["file_path"]))
    return file.source_path.resolve().parents[len(name.parts) - 1]


def _classify(
    mode: Mode,
    sink: SinkMatch,
    client: LLMCompletionClient,
    source: str,
    router: ModelRouterConfig,
) -> CryptographicFinding:
    if mode is Mode.BASIC:
        return classify_sink_with_guardrails(sink, client, source_text=source, router=router)
    return classify_sink_for_full_mode(sink, client, source_text=source, router=router, index=None)


def run_arm(
    mode: Mode,
    model: str,
    client: LLMCompletionClient,
    files: Sequence[GoldenFile],
    *,
    router: ModelRouterConfig | None = None,
) -> list[Answer]:
    """Ask ``model`` about every golden finding through one classifier.

    A finding the model cannot classify is recorded with the reason and the arm goes on.
    ``router`` is the routing that decides which answers count as routed.

    Raises:
        BudgetExceededError: The client's budget was reached. Nothing more is asked.
        LocalPathError: A prompt names a directory of this machine. Nothing more is asked.
    """
    routing = router or ModelRouterConfig()
    forced = ModelRouterConfig(fast_model=model, reasoning_model=model)
    answers: list[Answer] = []
    for file in files:
        if not file.sinks:
            continue
        source = file.source_path.read_text(encoding="utf-8")
        # Full mode reads the file by the path in the prompt when the model asks for more.
        with contextlib.chdir(_base_directory(file)):
            for sink in file.sinks:
                answers.append(_answer(mode, model, sink, client, source, forced, routing))
    return answers


def _answer(
    mode: Mode,
    model: str,
    sink: SinkMatch,
    client: LLMCompletionClient,
    source: str,
    forced: ModelRouterConfig,
    routing: ModelRouterConfig,
) -> Answer:
    file, line_number, pattern = sink_key(sink)
    routed = select_model(pattern, str(sink["context_window"]), routing) == model
    try:
        finding = _classify(mode, sink, client, source, forced)
    except (
        ClassificationError,
        CitationGuardrailError,
        ContextToolError,
        ValidationError,
    ) as exc:
        return Answer(
            file=file,
            line_number=line_number,
            matched_pattern=pattern,
            routed=routed,
            failure=short_reason(exc),
        )
    return Answer(
        file=file,
        line_number=line_number,
        matched_pattern=pattern,
        routed=routed,
        usage_category=finding.usage_category,
        migration_difficulty=finding.migration_difficulty,
        rationale=clean_model_text(finding.rationale)[:MAX_TEXT_CHARS].strip(),
        migration_guidance=clean_model_text(finding.migration_guidance)[:MAX_TEXT_CHARS].strip(),
    )


def run_accuracy(
    transport: CompletionTransport,
    *,
    budget_usd: float = DEFAULT_ACCURACY_BUDGET_USD,
    dataset_dir: Path = DEFAULT_DATASET,
    modes: Sequence[Mode] = tuple(Mode),
    router: ModelRouterConfig | None = None,
    today: str | None = None,
) -> AccuracyRun:
    """Run every mode with each of the router's two models and return all the answers.

    Every prompt goes through the path guard and the metered client, so the run stops
    before a call that could take it past ``budget_usd``.

    Raises:
        AccuracyError: The dataset has no finding, or the router names one model twice.
        BudgetExceededError: The budget was reached. No run is returned.
        LocalPathError: A prompt names a directory of this machine.
        UnpricedModelError: A model has no recorded price.
        ValueError: The budget is not a valid amount.
    """
    routing = router or ModelRouterConfig()
    models = (routing.fast_model, routing.reasoning_model)
    if models[0] == models[1]:
        raise AccuracyError("the router must name two different models")
    files = golden_files(dataset_dir)
    if not golden_keys(files):
        raise AccuracyError("the dataset has no finding to classify")
    client = MeteredClient(PathGuardTransport(transport), budget_usd=validate_budget(budget_usd))
    for model in models:
        client.price_of(model)
    arms: list[Arm] = []
    for mode in modes:
        for model in models:
            before = _usage_of(client, model)
            answers = run_arm(mode, model, client, files, router=routing)
            after = _usage_of(client, model)
            arms.append(
                Arm(
                    mode=mode,
                    model=model,
                    calls=after[0] - before[0],
                    prompt_tokens=after[1] - before[1],
                    completion_tokens=after[2] - before[2],
                    cost_usd=round(after[3] - before[3], 6),
                    answers=answers,
                )
            )
    return AccuracyRun(
        run_on=today or date.today().isoformat(),
        prompts_sha256=prompts_digest(),
        arms=arms,
    )


def _usage_of(client: MeteredClient, model: str) -> tuple[int, int, int, float]:
    record = client.usage.get(model)
    if record is None:
        return (0, 0, 0, 0.0)
    return (record.calls, record.prompt_tokens, record.completion_tokens, record.cost_usd)


@dataclass
class MockTransport:
    """A transport that gives every prompt the same schema-valid answer. No network."""

    usage_category: UsageCategory = UsageCategory.AUTH_SIGNER_CHECK
    migration_difficulty: MigrationDifficulty = MigrationDifficulty.HIGH
    prompts: list[tuple[str, str]] | None = None

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        """Record the prompt and return the fixed answer, with made-up token counts."""
        if self.prompts is None:
            self.prompts = []
        self.prompts.append((model, prompt))
        text = (
            f'{{"usage_category": "{self.usage_category.value}", '
            f'"migration_difficulty": "{self.migration_difficulty.value}", '
            '"rationale": "Mocked answer.", "migration_guidance": "Mocked guidance."}'
        )
        return Completion(text=text, prompt_tokens=len(prompt) // 4, completion_tokens=40)


def one_call_each_usd(
    files: Sequence[GoldenFile],
    *,
    modes: Sequence[Mode] = tuple(Mode),
    router: ModelRouterConfig | None = None,
    max_output_tokens: int = 400,
) -> float:
    """Return the most a run can cost if every finding takes one call in every arm.

    Each call is counted at its ceiling: one input token for every byte of the prompt
    and the full output allowance. Full mode may take more than one call for a finding,
    so this is not a ceiling on a run. The budget is.

    Raises:
        UnpricedModelError: A model has no recorded price.
    """
    routing = router or ModelRouterConfig()
    total = 0.0
    for model in (routing.fast_model, routing.reasoning_model):
        price = PRICES.get(model)
        if price is None:
            raise UnpricedModelError(f"no price is recorded for model {model!r}")
        for file in files:
            for sink in file.sinks:
                tokens = prompt_token_ceiling(build_classification_prompt(sink))
                total += price.cost(tokens, max_output_tokens) * len(modes)
    return total


# --- Command -----------------------------------------------------------------------------


def _print_stored(labels: UsageLabels, files: Sequence[GoldenFile]) -> int:
    for name, path in STORED_RUNS:
        run = load_run(path)
        print(f"{name} ({path.relative_to(ROOT).as_posix()})")
        print(format_scores(run, labels, settled_for_run(run.run_on, files)))
    return 0


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: CompletionTransport | None = None,
    today: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Score the classifiers against the hand labels of the golden findings."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Make a new run with a live model. Requires PQC_LIVE_LLM_EVAL=1 and LLM_API_KEY.",
    )
    parser.add_argument("--output", type=Path, default=None, help="File to write a new run to")
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=DEFAULT_ACCURACY_BUDGET_USD,
        help=f"Stop before this many US dollars are spent (at most {MAX_BUDGET_USD:.2f})",
    )
    args = parser.parse_args(argv)
    try:
        labels = load_labels()
        files = golden_files()
        check_labels_cover(labels, golden_keys(files))
        settled = settled_by_scanner(files)
        check_labels_fit_scanner(labels, settled)
        if not args.live:
            if args.output is not None:
                print("--output is for a new run; pass --live as well.", file=sys.stderr)
                return 2
            return _print_stored(labels, files)
        if args.output is None:
            print("A live run needs --output, the file to write it to.", file=sys.stderr)
            return 2
        output: Path = args.output.resolve()
        if output.exists():
            print(f"{output.name} exists; a stored run is kept as it was written.", file=sys.stderr)
            return 2
        budget = validate_budget(args.budget_usd)
        print(
            f"{len(golden_keys(files))} findings, {len(Mode) * 2} arms; one call for each "
            f"costs at most ${one_call_each_usd(files):.4f}; enforced budget ${budget:.2f}"
        )
        require_live_eval_ready(env)
        sender = transport if transport is not None else OpenAICompatibleClient.from_env()
        run = run_accuracy(sender, budget_usd=budget, today=today)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(render_run(run), encoding="utf-8")
        print(format_scores(run, labels, settled_for_run(run.run_on, files)))
        print(f"Wrote {output.name}")
        return 0
    except BudgetExceededError as exc:
        print(f"Stopped, and nothing was written: {short_reason(exc)}", file=sys.stderr)
        return 1
    except (
        AccuracyError,
        LiveEvalError,
        LocalPathError,
        UnpricedModelError,
        ClassificationError,
        ValueError,
    ) as exc:
        print(short_reason(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
