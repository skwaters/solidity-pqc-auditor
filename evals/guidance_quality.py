"""Measure migration guidance on the golden findings against points written beforehand.

``evals/guidance/expected_points.json`` holds, for each golden finding, the points good
guidance must make and the statements that would contradict the scanner. Each is a
regular expression, matched without regard to case. They were written before any call
to the guidance step (``llm.guidance``).

Two kinds of guidance are scored against the same points:

* the classifier's: the guidance written in the classification call, taken from the
  stored run ``evals/classification/third_run.json`` (full mode, as routed);
* the guidance step's: written by ``llm.guidance`` for the same findings, with the usage
  label of that same stored run, by each of the router's two models.

Print the scores of the four stored runs (no call is made):

    python evals/guidance_quality.py

Run it for real. It is metered, so it needs both switches and stops at a budget:

    PQC_LIVE_LLM_GUIDANCE=1 python evals/guidance_quality.py --live --budget-usd 0.30 \\
        --output evals/guidance/another_run.json

Since the fifth run the guidance step also writes the reason shown above the guidance.
``evals/guidance/expected_reasons.json`` holds, for each golden finding, the call its
reason must name, the function the line is in, and for six lines what it must not say.
It was written before any call that asks for a reason. The reasons of the
classification call are scored with it too, from the same stored run, with no call.

What the measure is: a keyword check. It shows whether a text states a point in one of
the wordings foreseen, and it cannot tell a true sentence from a false one that uses
the same words. ``evals/guidance/README.md`` says what follows from that.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, field_validator, model_validator  # noqa: E402

from evals.classification_accuracy import (  # noqa: E402
    _FILE_PATTERN,
    _MODEL_PATTERN,
    _SHA256_PATTERN,
    MAX_CALLS,
    MAX_FINDINGS,
    MAX_LINE_NUMBER,
    MAX_PATTERN_CHARS,
    MAX_TOKENS,
    THIRD_RUN_PATH,
    AccuracyError,
    AccuracyRun,
    Answer,
    FindingKey,
    Mode,
    _iso_date,
    _read_reason,
    _usage_of,
    load_run,
    routed_answers,
    sink_key,
)
from evals.live_eval import DEFAULT_DATASET, golden_files  # noqa: E402
from llm.classifier import (  # noqa: E402
    ClassificationPayload,
    LLMCompletionClient,
    ModelRouterConfig,
    OpenAICompatibleClient,
    SinkMatch,
    merge_sink_with_classification,
    select_model,
)
from llm.corpus_classifier import (  # noqa: E402
    MAX_REASON_CHARS,
    LocalPathError,
    PathGuardTransport,
    is_plain_text,
    short_reason,
)
from llm.guidance import (  # noqa: E402
    MAX_GUIDANCE_CHARS,
    MAX_RATIONALE_CHARS,
    GuidanceError,
    guidance_prompt_digest,
    speaks_of_function,
    write_guidance,
)
from llm.metered import (  # noqa: E402
    MAX_BUDGET_USD,
    BudgetExceededError,
    CompletionTransport,
    MeteredClient,
    UnpricedModelError,
    validate_budget,
)
from llm.reference_notes import notes_for_finding  # noqa: E402
from schemas.audit_schema import CryptographicFinding, StrictAuditModel  # noqa: E402

GUIDANCE_DIR = ROOT / "evals" / "guidance"
POINTS_PATH = GUIDANCE_DIR / "expected_points.json"
REASONS_PATH = GUIDANCE_DIR / "expected_reasons.json"
FIRST_RUN_PATH = GUIDANCE_DIR / "first_run.json"
SECOND_RUN_PATH = GUIDANCE_DIR / "second_run.json"
THIRD_RUN_PATH_GUIDANCE = GUIDANCE_DIR / "third_run.json"
FOURTH_RUN_PATH = GUIDANCE_DIR / "fourth_run.json"
# The first two runs were made with earlier prompts and notes. They are kept as a record.
STORED_RUNS = (FIRST_RUN_PATH, SECOND_RUN_PATH, THIRD_RUN_PATH_GUIDANCE, FOURTH_RUN_PATH)
LIVE_FLAG = "PQC_LIVE_LLM_GUIDANCE"
DEFAULT_GUIDANCE_BUDGET_USD = 0.30
MAX_GROUPS = 40
MAX_POINTS = 8
MAX_PATTERN_SOURCE_CHARS = 600
MAX_SAYS_CHARS = 200
MAX_NOTE_IDS = 12
# What the guidance of a run must still score for its reasons to ship. The third and
# fourth runs, made from one prompt, scored 43 and 41 points and 18 and 16 findings.
GUIDANCE_FLOOR_POINTS = 40
GUIDANCE_FLOOR_EVERY_POINT = 15
_FUNCTION_NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
_FUNCTION_HEADER = re.compile(rf"\bfunction\s+({_FUNCTION_NAME})\s*\(")


class GuidanceQualityError(Exception):
    """Raised when the points, a run or the dataset cannot be used as asked."""


# --- Expected points ---------------------------------------------------------------------


class Point(StrictAuditModel):
    """One statement, and the pattern that counts as a text making it."""

    says: str = Field(..., min_length=1, max_length=MAX_SAYS_CHARS)
    pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_SOURCE_CHARS)
    added_after_first_run: bool = False

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"pattern is not a regular expression: {exc}") from exc
        return value

    def found_in(self, text: str) -> bool:
        """Return whether the text makes this statement, in a wording the pattern foresees."""
        return re.search(self.pattern, text, flags=re.IGNORECASE) is not None


class PointGroup(StrictAuditModel):
    """The points for one kind of finding."""

    name: str = Field(..., pattern=r"^[A-Z][A-Z0-9_]{0,39}$")
    about: str = Field(..., min_length=1, max_length=MAX_SAYS_CHARS)
    points: list[Point] = Field(..., min_length=1, max_length=MAX_POINTS)
    must_not: list[Point] = Field(default_factory=list, max_length=MAX_POINTS)

    @model_validator(mode="after")
    def _points_were_all_written_first(self) -> PointGroup:
        if any(point.added_after_first_run for point in self.points):
            raise ValueError("only a must_not check may be added after the first run")
        return self

    def checks(self, *, as_first_written: bool) -> list[Point]:
        """Return the must_not checks, without the later ones when ``as_first_written``."""
        return [
            point
            for point in self.must_not
            if not (as_first_written and point.added_after_first_run)
        ]


class LocatedGroup(StrictAuditModel):
    """Which group's points apply to one golden finding."""

    file: str = Field(..., pattern=_FILE_PATTERN)
    line_number: int = Field(..., ge=1, le=MAX_LINE_NUMBER)
    matched_pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_CHARS)
    group: str = Field(..., min_length=1, max_length=40)

    @property
    def key(self) -> FindingKey:
        """Return what tells this finding from every other."""
        return (self.file, self.line_number, self.matched_pattern)


class ExpectedPoints(StrictAuditModel):
    """The points every golden finding's guidance is scored against."""

    written_on: str
    written_before_any_guidance_call: bool
    groups: list[PointGroup] = Field(..., min_length=1, max_length=MAX_GROUPS)
    findings: list[LocatedGroup] = Field(..., min_length=1, max_length=MAX_FINDINGS)

    @field_validator("written_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        return _iso_date(value)

    @model_validator(mode="after")
    def _findings_name_known_groups_once(self) -> ExpectedPoints:
        names = [group.name for group in self.groups]
        if len(set(names)) != len(names):
            raise ValueError("a group is listed twice")
        keys = [finding.key for finding in self.findings]
        if len(set(keys)) != len(keys):
            raise ValueError("a finding is listed twice")
        unknown = {finding.group for finding in self.findings} - set(names)
        if unknown:
            raise ValueError("a finding names a group that is not listed")
        return self

    def group_of(self) -> dict[FindingKey, PointGroup]:
        """Return each finding's group."""
        groups = {group.name: group for group in self.groups}
        return {finding.key: groups[finding.group] for finding in self.findings}


def load_points(path: Path = POINTS_PATH) -> ExpectedPoints:
    """Load the expected points.

    Raises:
        GuidanceQualityError: The file is missing or not valid.
    """
    try:
        return ExpectedPoints.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuidanceQualityError(f"invalid expected points: {_read_reason(exc)}") from exc


def check_points_cover(points: ExpectedPoints, keys: Sequence[FindingKey]) -> None:
    """Refuse points that do not name exactly the findings in ``keys``.

    Raises:
        GuidanceQualityError: A finding has no points, or points have no finding.
    """
    if set(points.group_of()) != set(keys) or len(set(keys)) != len(keys):
        raise GuidanceQualityError("the expected points do not cover the findings")


# --- Expected reasons --------------------------------------------------------------------


class ExpectedReason(StrictAuditModel):
    """What the reason of one golden finding must name, and what it must not say."""

    file: str = Field(..., pattern=_FILE_PATTERN)
    line_number: int = Field(..., ge=1, le=MAX_LINE_NUMBER)
    matched_pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_CHARS)
    names_call: str = Field(..., min_length=1, max_length=MAX_PATTERN_SOURCE_CHARS)
    function: str = Field(..., pattern=rf"^{_FUNCTION_NAME}$", max_length=80)
    must_not: list[Point] = Field(default_factory=list, max_length=MAX_POINTS)

    @field_validator("names_call")
    @classmethod
    def _pattern_compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"names_call is not a regular expression: {exc}") from exc
        return value

    @property
    def key(self) -> FindingKey:
        """Return what tells this finding from every other."""
        return (self.file, self.line_number, self.matched_pattern)

    def call_named_in(self, text: str) -> bool:
        """Return whether the text names the call, without regard to case."""
        return re.search(self.names_call, text, flags=re.IGNORECASE) is not None


class ExpectedReasons(StrictAuditModel):
    """What every golden finding's reason is scored against."""

    written_on: str
    written_before_any_reason_call: bool
    findings: list[ExpectedReason] = Field(..., min_length=1, max_length=MAX_FINDINGS)

    @field_validator("written_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        return _iso_date(value)

    @model_validator(mode="after")
    def _findings_are_listed_once(self) -> ExpectedReasons:
        keys = [finding.key for finding in self.findings]
        if len(set(keys)) != len(keys):
            raise ValueError("a finding is listed twice")
        return self

    def by_key(self) -> dict[FindingKey, ExpectedReason]:
        """Return what is expected of each finding."""
        return {finding.key: finding for finding in self.findings}


def load_reasons(path: Path = REASONS_PATH) -> ExpectedReasons:
    """Load the expected reasons.

    Raises:
        GuidanceQualityError: The file is missing or not valid.
    """
    try:
        return ExpectedReasons.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuidanceQualityError(f"invalid expected reasons: {_read_reason(exc)}") from exc


def check_reasons_cover(reasons: ExpectedReasons, keys: Sequence[FindingKey]) -> None:
    """Refuse expected reasons that do not name exactly the findings in ``keys``.

    Raises:
        GuidanceQualityError: A finding has no expected reason, or one has no finding.
    """
    if set(reasons.by_key()) != set(keys) or len(set(keys)) != len(keys):
        raise GuidanceQualityError("the expected reasons do not cover the findings")


def reasons_digest(path: Path = REASONS_PATH) -> str:
    """Return the SHA-256 of the expected reasons file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def other_functions(
    reasons: ExpectedReasons, dataset_dir: Path = DEFAULT_DATASET
) -> dict[FindingKey, frozenset[str]]:
    """Return, for each golden finding, the functions of its file that the line is not in.

    A function the matched line itself names is left out: a reason may say the line
    calls it. So is the function the line is in.

    Raises:
        GuidanceQualityError: The golden findings are not the ones the reasons name.
    """
    expected = reasons.by_key()
    found: dict[FindingKey, frozenset[str]] = {}
    for file in golden_files(dataset_dir):
        defined = set(_FUNCTION_HEADER.findall(file.source_path.read_text(encoding="utf-8")))
        for sink in file.sinks:
            key = sink_key(sink)
            if key not in expected:
                raise GuidanceQualityError("the expected reasons do not cover the findings")
            on_line = set(re.findall(_FUNCTION_NAME, str(sink["sink_line"])))
            found[key] = frozenset(defined - on_line - {expected[key].function})
    if set(found) != set(expected):
        raise GuidanceQualityError("the expected reasons do not cover the findings")
    return found


# --- A run -------------------------------------------------------------------------------


class GuidanceAnswer(StrictAuditModel):
    """The guidance one model wrote for one finding, or why there is none.

    ``rationale`` is the reason written in the same call. The first four runs were made
    before the step wrote one, so theirs is empty.
    """

    file: str = Field(..., pattern=_FILE_PATTERN)
    line_number: int = Field(..., ge=1, le=MAX_LINE_NUMBER)
    matched_pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_CHARS)
    routed: bool
    rationale: str = Field(default="", max_length=MAX_RATIONALE_CHARS)
    migration_guidance: str = Field(default="", max_length=MAX_GUIDANCE_CHARS)
    note_ids: list[str] = Field(default_factory=list, max_length=MAX_NOTE_IDS)
    prompt_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")
    failure: str = Field(default="", max_length=MAX_REASON_CHARS)

    @field_validator("rationale", "migration_guidance", "failure")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if value and not is_plain_text(value):
            raise ValueError("stored text must be one plain line")
        return value

    @model_validator(mode="after")
    def _is_guidance_or_a_failure(self) -> GuidanceAnswer:
        if bool(self.migration_guidance) == bool(self.failure):
            raise ValueError("an answer is guidance or a failure, and not both")
        if bool(self.migration_guidance) != bool(self.prompt_sha256):
            raise ValueError("guidance carries the digest of its prompt, and a failure none")
        if self.failure and self.note_ids:
            raise ValueError("a failure carries no notes")
        if self.failure and self.rationale:
            raise ValueError("a failure carries no reason")
        return self

    @property
    def key(self) -> FindingKey:
        """Return what tells this finding from every other."""
        return (self.file, self.line_number, self.matched_pattern)


class GuidanceArm(StrictAuditModel):
    """One model writing guidance for every finding."""

    model: str = Field(..., pattern=_MODEL_PATTERN)
    calls: int = Field(..., ge=0, le=MAX_CALLS)
    prompt_tokens: int = Field(..., ge=0, le=MAX_TOKENS)
    completion_tokens: int = Field(..., ge=0, le=MAX_TOKENS)
    cost_usd: float = Field(..., ge=0, le=MAX_BUDGET_USD)
    answers: list[GuidanceAnswer] = Field(..., min_length=1, max_length=MAX_FINDINGS)


class GuidanceRun(StrictAuditModel):
    """Every guidance of every model of one run.

    ``usage_from`` names the stored classification run whose usage labels the findings
    carried, and ``usage_prompts_sha256`` is that run's own prompt digest.
    ``reasons_sha256`` is the digest of the expected reasons file as it was when the run
    was made. A run made before the step wrote reasons has none.
    """

    run_on: str
    usage_from: str = Field(..., pattern=r"^[a-z_]{1,40}\.json$")
    usage_prompts_sha256: str = Field(..., pattern=_SHA256_PATTERN)
    reasons_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")
    arms: list[GuidanceArm] = Field(..., min_length=1, max_length=4)

    @field_validator("run_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        return _iso_date(value)

    @model_validator(mode="after")
    def _arms_fit_each_other(self) -> GuidanceRun:
        models = [arm.model for arm in self.arms]
        if len(set(models)) != len(models):
            raise ValueError("a model is run twice")
        first = [answer.key for answer in self.arms[0].answers]
        if len(set(first)) != len(first):
            raise ValueError("an arm answers a finding twice")
        for arm in self.arms[1:]:
            if [answer.key for answer in arm.answers] != first:
                raise ValueError("every arm must answer the same findings in the same order")
        routed = [answer.key for arm in self.arms for answer in arm.answers if answer.routed]
        if sorted(routed) != sorted(first):
            raise ValueError("each finding is routed to exactly one model")
        reasons = {
            bool(answer.rationale)
            for arm in self.arms
            for answer in arm.answers
            if answer.migration_guidance
        }
        if len(reasons) > 1:
            raise ValueError("every guidance of a run carries a reason, or none does")
        if (True in reasons) != bool(self.reasons_sha256):
            raise ValueError("a run with reasons carries the digest of what they are scored by")
        return self

    @property
    def cost_usd(self) -> float:
        """Return what the whole run cost."""
        return sum(arm.cost_usd for arm in self.arms)

    @property
    def calls(self) -> int:
        """Return how many calls the whole run made."""
        return sum(arm.calls for arm in self.arms)

    @property
    def has_reasons(self) -> bool:
        """Return whether the step wrote reasons in this run."""
        return bool(self.reasons_sha256)

    def routed(self) -> list[GuidanceAnswer]:
        """Return, for each finding, the guidance of the model the router chooses."""
        chosen = {
            answer.key: answer for arm in self.arms for answer in arm.answers if answer.routed
        }
        return [chosen[answer.key] for answer in self.arms[0].answers]


def render_run(run: GuidanceRun) -> str:
    """Return the stored form of a run."""
    return run.model_dump_json(indent=2) + "\n"


def load_guidance_run(path: Path = FOURTH_RUN_PATH) -> GuidanceRun:
    """Load a stored run.

    Raises:
        GuidanceQualityError: The file is missing or not valid.
    """
    try:
        return GuidanceRun.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuidanceQualityError(f"invalid stored run {path.name}: {_read_reason(exc)}") from exc


# --- Scores ------------------------------------------------------------------------------


@dataclass(frozen=True)
class GuidanceScore:
    """How a set of guidance texts did against the expected points."""

    findings: int
    written: int
    points: int
    points_made: int
    every_point_made: int
    checked_for_contradiction: int
    contradictions: int


def score_texts(
    texts: Mapping[FindingKey, str], points: ExpectedPoints, *, as_first_written: bool = False
) -> GuidanceScore:
    """Score one guidance text per finding. A finding with no text makes no point.

    ``as_first_written`` leaves out the must_not checks added after the first run was
    read, so a score can be given under the checks that were fixed before any call.

    Raises:
        GuidanceQualityError: A text is for a finding that has no points.
    """
    groups = points.group_of()
    if set(texts) - set(groups):
        raise GuidanceQualityError("a guidance is for a finding that has no points")
    made = every = contradictions = total = checked = 0
    for key, group in groups.items():
        text = texts.get(key, "")
        hits = sum(point.found_in(text) for point in group.points) if text else 0
        total += len(group.points)
        made += hits
        every += hits == len(group.points)
        checks = group.checks(as_first_written=as_first_written)
        checked += bool(checks)
        contradictions += bool(text) and any(point.found_in(text) for point in checks)
    return GuidanceScore(
        findings=len(groups),
        written=sum(bool(texts.get(key)) for key in groups),
        points=total,
        points_made=made,
        every_point_made=every,
        checked_for_contradiction=checked,
        contradictions=contradictions,
    )


def classifier_guidance(run: AccuracyRun) -> dict[FindingKey, str]:
    """Return the guidance the classification call wrote for each finding, as routed."""
    return {answer.key: answer.migration_guidance for answer in routed_answers(run, Mode.FULL)}


def step_guidance(answers: Sequence[GuidanceAnswer]) -> dict[FindingKey, str]:
    """Return the guidance step's text for each finding."""
    return {answer.key: answer.migration_guidance for answer in answers}


def is_better(new: GuidanceScore, old: GuidanceScore) -> bool:
    """Return whether new guidance may replace old: more points, and no contradiction.

    It must also be written for every finding the old one was written for.
    """
    return (
        new.contradictions == 0
        and new.points_made > old.points_made
        and new.every_point_made >= old.every_point_made
        and new.written >= old.written
    )


@dataclass(frozen=True)
class ReasonScore:
    """How a set of reasons did against the expected reasons."""

    findings: int
    written: int
    call_named: int
    right_function: int
    wrong_function: int
    checked_must_not: int
    must_not_said: int


def score_reasons(
    texts: Mapping[FindingKey, str],
    reasons: ExpectedReasons,
    elsewhere: Mapping[FindingKey, Collection[str]],
) -> ReasonScore:
    """Score one reason per finding. A finding with no reason names nothing.

    ``elsewhere`` gives, for each finding, the functions the line is not in
    (``other_functions``). A reason that speaks of one of them as a function counts as
    placing the line wrongly, whatever else it says.

    Raises:
        GuidanceQualityError: A reason is for a finding with nothing expected of it.
    """
    expected = reasons.by_key()
    if set(texts) - set(expected):
        raise GuidanceQualityError("a reason is for a finding that has nothing expected of it")
    named = right = wrong = checked = said = 0
    for key, want in expected.items():
        text = texts.get(key, "")
        checked += bool(want.must_not)
        if not text:
            continue
        named += want.call_named_in(text)
        right += speaks_of_function(text, want.function)
        wrong += any(speaks_of_function(text, name) for name in sorted(elsewhere.get(key, ())))
        said += any(point.found_in(text) for point in want.must_not)
    return ReasonScore(
        findings=len(expected),
        written=sum(bool(texts.get(key)) for key in expected),
        call_named=named,
        right_function=right,
        wrong_function=wrong,
        checked_must_not=checked,
        must_not_said=said,
    )


def classifier_reasons(run: AccuracyRun) -> dict[FindingKey, str]:
    """Return the reason the classification call wrote for each finding, as routed."""
    return {answer.key: answer.rationale for answer in routed_answers(run, Mode.FULL)}


def step_reasons(answers: Sequence[GuidanceAnswer]) -> dict[FindingKey, str]:
    """Return the guidance step's reason for each finding."""
    return {answer.key: answer.rationale for answer in answers}


def reasons_are_better(new: ReasonScore, old: ReasonScore) -> bool:
    """Return whether new reasons may replace old ones.

    They name more calls and place more lines in the right function, place none in a
    wrong one, say nothing they must not, and are written for every finding the old
    ones were written for. The rule was fixed before any reason was asked for.
    """
    return (
        new.call_named > old.call_named
        and new.right_function > old.right_function
        and new.wrong_function == 0
        and new.must_not_said == 0
        and new.written >= old.written
    )


def guidance_holds(score: GuidanceScore) -> bool:
    """Return whether guidance written in the same call as a reason is still good enough.

    It may not fall below the earlier runs by more than those runs differed from each
    other: 40 points, every point for 15 findings, and no contradiction.
    """
    return (
        score.points_made >= GUIDANCE_FLOOR_POINTS
        and score.every_point_made >= GUIDANCE_FLOOR_EVERY_POINT
        and score.contradictions == 0
    )


def _reason_line(name: str, score: ReasonScore) -> str:
    return (
        f"  {name}: names the call for {score.call_named} of {score.findings}; places the "
        f"line in the right function for {score.right_function}, in a wrong one for "
        f"{score.wrong_function}; says what it must not on {score.must_not_said} of the "
        f"{score.checked_must_not} checked; written for {score.written} of {score.findings}"
    )


def format_reason_scores(
    run: GuidanceRun,
    usage_run: AccuracyRun,
    points: ExpectedPoints,
    reasons: ExpectedReasons,
    elsewhere: Mapping[FindingKey, Collection[str]],
) -> str:
    """Return the scores of the classifier's reasons and of each arm's, with the verdict.

    A run made before the step wrote reasons gets the classifier's line only.
    """
    old = score_reasons(classifier_reasons(usage_run), reasons, elsewhere)
    lines = [_reason_line("reasons of the classification call (full mode, as routed)", old)]
    if not run.has_reasons:
        return "\n".join(lines)
    for arm in run.arms:
        new = score_reasons(step_reasons(arm.answers), reasons, elsewhere)
        lines.append(_reason_line(f"reasons of the guidance step, {arm.model}", new))
    for arm in run.arms:
        new = score_reasons(step_reasons(arm.answers), reasons, elsewhere)
        guidance = score_texts(step_guidance(arm.answers), points)
        verdict = (
            "may ship"
            if reasons_are_better(new, old) and guidance_holds(guidance)
            else "may not ship"
        )
        lines.append(f"  {arm.model}: the reasons of the guidance step {verdict}")
    return "\n".join(lines)


def _line(name: str, texts: Mapping[FindingKey, str], points: ExpectedPoints) -> str:
    score = score_texts(texts, points)
    first = score_texts(texts, points, as_first_written=True)
    return (
        f"  {name}: {score.points_made} of {score.points} points made; every point made "
        f"for {score.every_point_made} of {score.findings} findings; contradicts the "
        f"scanner or itself on {score.contradictions} of the "
        f"{score.checked_for_contradiction} checked ({first.contradictions} of "
        f"{first.checked_for_contradiction} under the checks as first written); written "
        f"for {score.written} of {score.findings}"
    )


def format_scores(run: GuidanceRun, usage_run: AccuracyRun, points: ExpectedPoints) -> str:
    """Return the scores of the classifier's guidance and of each arm of a run."""
    old = classifier_guidance(usage_run)
    lines = [
        f"run of {run.run_on}: {run.calls} calls, ${run.cost_usd:.4f}",
        _line("the classification call (full mode, as routed)", old, points),
    ]
    for arm in run.arms:
        lines.append(_line(f"the guidance step, {arm.model}", step_guidance(arm.answers), points))
    routed = step_guidance(run.routed())
    lines.append(_line("the guidance step, as routed", routed, points))
    for arm in run.arms:
        verdict = (
            "better"
            if is_better(score_texts(step_guidance(arm.answers), points), score_texts(old, points))
            else "not better"
        )
        lines.append(f"  {arm.model}: the guidance step is {verdict} than the classification call")
    return "\n".join(lines)


# --- Running -----------------------------------------------------------------------------


def golden_findings(
    usage_run: AccuracyRun, dataset_dir: Path = DEFAULT_DATASET
) -> list[tuple[SinkMatch, CryptographicFinding | None]]:
    """Return each golden sink with the finding full mode made of it in ``usage_run``.

    The finding is ``None`` where that run has no classification for the sink.

    Raises:
        GuidanceQualityError: The run does not answer exactly the golden findings.
    """
    answers: dict[FindingKey, Answer] = {
        answer.key: answer for answer in routed_answers(usage_run, Mode.FULL)
    }
    sinks = [sink for file in golden_files(dataset_dir) for sink in file.sinks]
    if [sink_key(sink) for sink in sinks] != list(answers):
        raise GuidanceQualityError("the stored run does not answer the golden findings")
    paired: list[tuple[SinkMatch, CryptographicFinding | None]] = []
    for sink in sinks:
        answer = answers[sink_key(sink)]
        if answer.usage_category is None or answer.migration_difficulty is None:
            paired.append((sink, None))
            continue
        payload = ClassificationPayload(
            usage_category=answer.usage_category,
            migration_difficulty=answer.migration_difficulty,
            rationale=answer.rationale,
            migration_guidance=answer.migration_guidance,
        )
        paired.append((sink, merge_sink_with_classification(sink, payload)))
    return paired


def _guide(
    sink: SinkMatch,
    finding: CryptographicFinding | None,
    model: str,
    client: LLMCompletionClient,
    routing: ModelRouterConfig,
) -> GuidanceAnswer:
    file, line_number, pattern = sink_key(sink)
    routed = select_model(pattern, str(sink["context_window"]), routing) == model

    def answer(**fields: object) -> GuidanceAnswer:
        return GuidanceAnswer.model_validate(
            {
                "file": file,
                "line_number": line_number,
                "matched_pattern": pattern,
                "routed": routed,
                **fields,
            }
        )

    if finding is None:
        return answer(failure="the finding has no classification")
    try:
        guidance = write_guidance(finding, client, model=model)
    except GuidanceError as exc:
        return answer(failure=short_reason(exc))
    return answer(
        rationale=guidance.reason,
        migration_guidance=guidance.text,
        note_ids=list(guidance.note_ids),
        prompt_sha256=guidance.prompt_sha256,
    )


def run_guidance(
    transport: CompletionTransport,
    usage_run: AccuracyRun,
    *,
    usage_from: str = THIRD_RUN_PATH.name,
    budget_usd: float = DEFAULT_GUIDANCE_BUDGET_USD,
    dataset_dir: Path = DEFAULT_DATASET,
    router: ModelRouterConfig | None = None,
    today: str | None = None,
    reasons_path: Path = REASONS_PATH,
) -> GuidanceRun:
    """Have each of the router's two models write a reason and guidance for every golden finding.

    The run records the digest of the expected reasons file as it is now.

    Raises:
        GuidanceQualityError: The router names one model twice, or the stored run does
            not answer the golden findings.
        BudgetExceededError: The budget was reached. No run is returned.
        LocalPathError: A prompt names a directory of this machine.
        UnpricedModelError: A model has no recorded price.
        ValueError: The budget is not a valid amount.
    """
    routing = router or ModelRouterConfig()
    models = (routing.fast_model, routing.reasoning_model)
    if models[0] == models[1]:
        raise GuidanceQualityError("the router must name two different models")
    paired = golden_findings(usage_run, dataset_dir)
    client = MeteredClient(PathGuardTransport(transport), budget_usd=validate_budget(budget_usd))
    for model in models:
        client.price_of(model)
    arms: list[GuidanceArm] = []
    for model in models:
        before = _usage_of(client, model)
        answers = [_guide(sink, finding, model, client, routing) for sink, finding in paired]
        after = _usage_of(client, model)
        arms.append(
            GuidanceArm(
                model=model,
                calls=after[0] - before[0],
                prompt_tokens=after[1] - before[1],
                completion_tokens=after[2] - before[2],
                cost_usd=round(after[3] - before[3], 6),
                answers=answers,
            )
        )
    return GuidanceRun(
        run_on=today or date.today().isoformat(),
        usage_from=usage_from,
        usage_prompts_sha256=usage_run.prompts_sha256,
        reasons_sha256=reasons_digest(reasons_path),
        arms=arms,
    )


def out_of_date(run: GuidanceRun, usage_run: AccuracyRun) -> list[FindingKey]:
    """Return the findings whose stored guidance was written from a prompt that has changed.

    The prompt holds the quoted source, the scanner's answer, the usage label and the
    notes, so a change to any of them is seen here.
    """
    current: dict[FindingKey, str] = {}
    for sink, finding in golden_findings(usage_run):
        if finding is not None:
            notes = notes_for_finding(
                finding.primitive_type, finding.usage_category, finding.signer_support
            )
            current[sink_key(sink)] = guidance_prompt_digest(finding, notes)
    return sorted(
        {
            answer.key
            for arm in run.arms
            for answer in arm.answers
            if answer.prompt_sha256 and answer.prompt_sha256 != current.get(answer.key)
        }
    )


def points_digest(path: Path = POINTS_PATH) -> str:
    """Return the SHA-256 of the expected points file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: CompletionTransport | None = None,
    today: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Score migration guidance on the golden findings against expected points."
    )
    parser.add_argument("--output", type=Path, default=None, help="Run file to write")
    parser.add_argument(
        "--live", action="store_true", help=f"Call a live model. Requires {LIVE_FLAG}=1."
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=DEFAULT_GUIDANCE_BUDGET_USD,
        help="Stop before this many US dollars are spent",
    )
    args = parser.parse_args(argv)
    environment = os.environ if env is None else env
    try:
        budget = validate_budget(args.budget_usd)
        points = load_points()
        reasons = load_reasons()
        usage_run = load_run(THIRD_RUN_PATH)
        check_points_cover(points, usage_run.keys())
        check_reasons_cover(reasons, usage_run.keys())
        elsewhere = other_functions(reasons)
        if not args.live:
            for path in STORED_RUNS:
                stored = load_guidance_run(path)
                print(f"{path.name}")
                print(format_scores(stored, usage_run, points))
                if stored.has_reasons:
                    print(format_reason_scores(stored, usage_run, points, reasons, elsewhere))
            return 0
        if args.output is None:
            print("A live run needs --output, the run file to write.", file=sys.stderr)
            return 2
        output: Path = args.output.resolve()
        if environment.get(LIVE_FLAG, "") != "1":
            print(f"A live run requires {LIVE_FLAG}=1.", file=sys.stderr)
            return 2
        sender = transport if transport is not None else OpenAICompatibleClient.from_env()
        run = run_guidance(sender, usage_run, budget_usd=budget, today=today)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(render_run(run), encoding="utf-8")
        print(format_scores(run, usage_run, points))
        print(format_reason_scores(run, usage_run, points, reasons, elsewhere))
        print(f"Wrote {output.name}")
        return 0
    except BudgetExceededError:
        print("The budget was reached. No run was written.", file=sys.stderr)
        return 1
    except (
        GuidanceQualityError,
        AccuracyError,
        LocalPathError,
        UnpricedModelError,
        ValueError,
    ) as exc:
        print(short_reason(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
