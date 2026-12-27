"""Measure the reasons of the golden findings against expected reasons written beforehand.

``evals/guidance/expected_reasons.json`` holds, for each golden finding, the call its
reason must name, the function the line is in, and for six lines what the reason must
not say. Each pattern is matched without regard to case. The file was written and
committed before any call that asks for a reason.

Three kinds of reasons are scored against it:

* the classifier's: the reason written in the classification call, taken from the stored
  run ``evals/classification/third_run.json`` (full mode, as routed);
* the same call's: the reason written together with the guidance in
  ``evals/guidance/fifth_run.json``, a prompt that did not ship;
* the reason step's: written by ``llm.reason`` for the same findings, with the usage
  label of that same stored classification run, by each of the router's two models.
  Two runs of it are stored: ``reason_run.json`` (issue #218) and
  ``second_reason_run.json`` (issue #222, after the prompt and the checks changed).

None of them met its rule, so full mode does not use the step. The rule of the last run
also asks for a reading by hand, which nothing here makes: the verdict printed is on the
scores alone.

Print the stored scores (no call is made):

    python evals/reason_quality.py

Run it for real. It is metered, so it needs both switches and stops at a budget:

    PQC_LIVE_LLM_GUIDANCE=1 python evals/reason_quality.py --live --budget-usd 0.15 \\
        --output evals/guidance/another_reason_run.json

What the measure is: a keyword check. It shows whether a reason names a call and speaks
of a function in one of the wordings foreseen. It cannot tell a true sentence from a
false one that uses the same words. ``evals/guidance/README.md`` says what follows.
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
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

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
    FindingKey,
    Mode,
    _iso_date,
    _read_reason,
    _usage_of,
    load_run,
    routed_answers,
    sink_key,
)
from evals.guidance_quality import (  # noqa: E402
    GUIDANCE_DIR,
    LIVE_FLAG,
    MAX_PATTERN_SOURCE_CHARS,
    MAX_POINTS,
    SAME_CALL_RUN_PATH,
    GuidanceQualityError,
    GuidanceRun,
    Point,
    golden_findings,
    load_guidance_run,
)
from evals.live_eval import DEFAULT_DATASET, golden_files  # noqa: E402
from llm.classifier import (  # noqa: E402
    LLMCompletionClient,
    ModelRouterConfig,
    OpenAICompatibleClient,
    SinkMatch,
    select_model,
)
from llm.corpus_classifier import (  # noqa: E402
    MAX_REASON_CHARS,
    LocalPathError,
    PathGuardTransport,
    is_plain_text,
    short_reason,
)
from llm.line_functions import speaks_of_function  # noqa: E402
from llm.metered import (  # noqa: E402
    MAX_BUDGET_USD,
    BudgetExceededError,
    CompletionTransport,
    MeteredClient,
    UnpricedModelError,
    validate_budget,
)
from llm.reason import (  # noqa: E402
    MAX_RATIONALE_CHARS,
    ReasonError,
    reason_model,
    reason_prompt_digest,
    write_reason,
)
from schemas.audit_schema import CryptographicFinding, StrictAuditModel  # noqa: E402

REASONS_PATH = GUIDANCE_DIR / "expected_reasons.json"
REASON_RUN_PATH = GUIDANCE_DIR / "reason_run.json"
SECOND_REASON_RUN_PATH = GUIDANCE_DIR / "second_reason_run.json"
# The stored runs of the step, in the order they were made.
STORED_REASON_RUNS = (REASON_RUN_PATH, SECOND_REASON_RUN_PATH)
DEFAULT_REASON_BUDGET_USD = 0.15
_FUNCTION_NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
_FUNCTION_HEADER = re.compile(rf"\bfunction\s+({_FUNCTION_NAME})\s*\(")


class ReasonQualityError(GuidanceQualityError):
    """Raised when the expected reasons, a run or the dataset cannot be used as asked."""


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
        ReasonQualityError: The file is missing or not valid.
    """
    try:
        return ExpectedReasons.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReasonQualityError(f"invalid expected reasons: {_read_reason(exc)}") from exc


def check_reasons_cover(reasons: ExpectedReasons, keys: Sequence[FindingKey]) -> None:
    """Refuse expected reasons that do not name exactly the findings in ``keys``.

    Raises:
        ReasonQualityError: A finding has no expected reason, or one has no finding.
    """
    if set(reasons.by_key()) != set(keys) or len(set(keys)) != len(keys):
        raise ReasonQualityError("the expected reasons do not cover the findings")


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
        ReasonQualityError: The golden findings are not the ones the reasons name.
    """
    expected = reasons.by_key()
    found: dict[FindingKey, frozenset[str]] = {}
    for file in golden_files(dataset_dir):
        defined = set(_FUNCTION_HEADER.findall(file.source_path.read_text(encoding="utf-8")))
        for sink in file.sinks:
            key = sink_key(sink)
            if key not in expected:
                raise ReasonQualityError("the expected reasons do not cover the findings")
            on_line = set(re.findall(_FUNCTION_NAME, str(sink["sink_line"])))
            found[key] = frozenset(defined - on_line - {expected[key].function})
    if set(found) != set(expected):
        raise ReasonQualityError("the expected reasons do not cover the findings")
    return found


# --- A run -------------------------------------------------------------------------------


class ReasonAnswer(StrictAuditModel):
    """The reason one model wrote for one finding, or why there is none."""

    file: str = Field(..., pattern=_FILE_PATTERN)
    line_number: int = Field(..., ge=1, le=MAX_LINE_NUMBER)
    matched_pattern: str = Field(..., min_length=1, max_length=MAX_PATTERN_CHARS)
    routed: bool
    rationale: str = Field(default="", max_length=MAX_RATIONALE_CHARS)
    prompt_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")
    failure: str = Field(default="", max_length=MAX_REASON_CHARS)

    @field_validator("rationale", "failure")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if value and not is_plain_text(value):
            raise ValueError("stored text must be one plain line")
        return value

    @model_validator(mode="after")
    def _is_a_reason_or_a_failure(self) -> ReasonAnswer:
        if bool(self.rationale) == bool(self.failure):
            raise ValueError("an answer is a reason or a failure, and not both")
        if bool(self.rationale) != bool(self.prompt_sha256):
            raise ValueError("a reason carries the digest of its prompt, and a failure none")
        return self

    @property
    def key(self) -> FindingKey:
        """Return what tells this finding from every other."""
        return (self.file, self.line_number, self.matched_pattern)


class ReasonArm(StrictAuditModel):
    """One model writing the reason of every finding."""

    model: str = Field(..., pattern=_MODEL_PATTERN)
    calls: int = Field(..., ge=0, le=MAX_CALLS)
    prompt_tokens: int = Field(..., ge=0, le=MAX_TOKENS)
    completion_tokens: int = Field(..., ge=0, le=MAX_TOKENS)
    cost_usd: float = Field(..., ge=0, le=MAX_BUDGET_USD)
    answers: list[ReasonAnswer] = Field(..., min_length=1, max_length=MAX_FINDINGS)


class ReasonRun(StrictAuditModel):
    """Every reason of every model of one run.

    ``usage_from`` names the stored classification run whose usage labels the findings
    carried, and ``usage_prompts_sha256`` is that run's own prompt digest.
    ``reasons_sha256`` is the digest of the expected reasons file when the run was made.
    """

    run_on: str
    usage_from: str = Field(..., pattern=r"^[a-z_]{1,40}\.json$")
    usage_prompts_sha256: str = Field(..., pattern=_SHA256_PATTERN)
    reasons_sha256: str = Field(..., pattern=_SHA256_PATTERN)
    arms: list[ReasonArm] = Field(..., min_length=1, max_length=4)

    @field_validator("run_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        return _iso_date(value)

    @model_validator(mode="after")
    def _arms_fit_each_other(self) -> ReasonRun:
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
        return self

    @property
    def cost_usd(self) -> float:
        """Return what the whole run cost."""
        return sum(arm.cost_usd for arm in self.arms)

    @property
    def calls(self) -> int:
        """Return how many calls the whole run made."""
        return sum(arm.calls for arm in self.arms)

    def arm_of(self, model: str) -> ReasonArm:
        """Return one model's arm.

        Raises:
            ReasonQualityError: The run has no arm of that model.
        """
        for arm in self.arms:
            if arm.model == model:
                return arm
        raise ReasonQualityError(f"the run has no arm of {model}")


def render_run(run: ReasonRun) -> str:
    """Return the stored form of a run."""
    return run.model_dump_json(indent=2) + "\n"


def load_reason_run(path: Path = REASON_RUN_PATH) -> ReasonRun:
    """Load a stored run.

    Raises:
        ReasonQualityError: The file is missing or not valid.
    """
    try:
        return ReasonRun.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReasonQualityError(f"invalid stored run {path.name}: {_read_reason(exc)}") from exc


# --- Scores ------------------------------------------------------------------------------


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
        ReasonQualityError: A reason is for a finding with nothing expected of it.
    """
    expected = reasons.by_key()
    if set(texts) - set(expected):
        raise ReasonQualityError("a reason is for a finding that has nothing expected of it")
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


def same_call_reasons(run: GuidanceRun, model: str) -> dict[FindingKey, str]:
    """Return the reasons one model wrote in the run that asked for guidance too.

    Raises:
        ReasonQualityError: The run has no arm of that model.
    """
    for arm in run.arms:
        if arm.model == model:
            return {answer.key: answer.rationale for answer in arm.answers}
    raise ReasonQualityError(f"the run has no arm of {model}")


def step_reasons(answers: Sequence[ReasonAnswer]) -> dict[FindingKey, str]:
    """Return the reason step's text for each finding."""
    return {answer.key: answer.rationale for answer in answers}


def may_ship(new: ReasonScore, old: ReasonScore) -> bool:
    """Return whether the scores of new reasons allow them to replace old ones.

    They name more calls and place more lines in the right function, place none in a
    wrong one, say nothing they must not, and are written for every finding. The rule
    was fixed before any reason was asked for. Issue #222 added a reading by hand to
    it, so scores that pass here are needed and are not enough.
    """
    return (
        new.call_named > old.call_named
        and new.right_function > old.right_function
        and new.wrong_function == 0
        and new.must_not_said == 0
        and new.written == new.findings
    )


def _line(name: str, score: ReasonScore) -> str:
    return (
        f"  {name}: names the call for {score.call_named} of {score.findings}; places the "
        f"line in the right function for {score.right_function}, in a wrong one for "
        f"{score.wrong_function}; says what it must not on {score.must_not_said} of the "
        f"{score.checked_must_not} checked; written for {score.written} of {score.findings}"
    )


def format_scores(
    run: ReasonRun,
    usage_run: AccuracyRun,
    reasons: ExpectedReasons,
    elsewhere: Mapping[FindingKey, Collection[str]],
    *,
    same_call: GuidanceRun | None = None,
    router: ModelRouterConfig | None = None,
) -> str:
    """Return the scores of the classifier's reasons and of each arm's, with the verdict.

    The verdict is on the scores of the model that would write the reasons that ship.
    It is not the whole rule: see ``may_ship``.
    """
    old = score_reasons(classifier_reasons(usage_run), reasons, elsewhere)
    lines = [
        f"run of {run.run_on}: {run.calls} calls, ${run.cost_usd:.4f}",
        _line("the classification call (full mode, as routed)", old),
    ]
    if same_call is not None:
        for earlier in same_call.arms:
            texts = same_call_reasons(same_call, earlier.model)
            score = score_reasons(texts, reasons, elsewhere)
            lines.append(_line(f"in the guidance call, {earlier.model} (did not ship)", score))
    for arm in run.arms:
        score = score_reasons(step_reasons(arm.answers), reasons, elsewhere)
        lines.append(_line(f"the reason step, {arm.model}", score))
    writer = reason_model(router)
    new = score_reasons(step_reasons(run.arm_of(writer).answers), reasons, elsewhere)
    verdict = "meet" if may_ship(new, old) else "do not meet"
    lines.append(f"  {writer} would write the reasons that ship: its scores {verdict} the rule")
    return "\n".join(lines)


# --- Running -----------------------------------------------------------------------------


def _reason(
    sink: SinkMatch,
    finding: CryptographicFinding | None,
    model: str,
    client: LLMCompletionClient,
    routing: ModelRouterConfig,
) -> ReasonAnswer:
    file, line_number, pattern = sink_key(sink)
    routed = select_model(pattern, str(sink["context_window"]), routing) == model

    def answer(**fields: object) -> ReasonAnswer:
        return ReasonAnswer.model_validate(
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
        reason = write_reason(finding, client, model=model)
    except ReasonError as exc:
        return answer(failure=short_reason(exc))
    return answer(rationale=reason.text, prompt_sha256=reason.prompt_sha256)


def run_reasons(
    transport: CompletionTransport,
    usage_run: AccuracyRun,
    *,
    usage_from: str = THIRD_RUN_PATH.name,
    budget_usd: float = DEFAULT_REASON_BUDGET_USD,
    dataset_dir: Path = DEFAULT_DATASET,
    router: ModelRouterConfig | None = None,
    today: str | None = None,
    reasons_path: Path = REASONS_PATH,
) -> ReasonRun:
    """Have each of the router's two models write the reason of every golden finding.

    The run records the digest of the expected reasons file as it is now.

    Raises:
        ReasonQualityError: The router names one model twice.
        GuidanceQualityError: The stored run does not answer the golden findings.
        BudgetExceededError: The budget was reached. No run is returned.
        LocalPathError: A prompt names a directory of this machine.
        UnpricedModelError: A model has no recorded price.
        ValueError: The budget is not a valid amount.
    """
    routing = router or ModelRouterConfig()
    models = (routing.fast_model, routing.reasoning_model)
    if models[0] == models[1]:
        raise ReasonQualityError("the router must name two different models")
    paired = golden_findings(usage_run, dataset_dir)
    client = MeteredClient(PathGuardTransport(transport), budget_usd=validate_budget(budget_usd))
    for model in models:
        client.price_of(model)
    arms: list[ReasonArm] = []
    for model in models:
        before = _usage_of(client, model)
        answers = [_reason(sink, finding, model, client, routing) for sink, finding in paired]
        after = _usage_of(client, model)
        arms.append(
            ReasonArm(
                model=model,
                calls=after[0] - before[0],
                prompt_tokens=after[1] - before[1],
                completion_tokens=after[2] - before[2],
                cost_usd=round(after[3] - before[3], 6),
                answers=answers,
            )
        )
    return ReasonRun(
        run_on=today or date.today().isoformat(),
        usage_from=usage_from,
        usage_prompts_sha256=usage_run.prompts_sha256,
        reasons_sha256=reasons_digest(reasons_path),
        arms=arms,
    )


def out_of_date(run: ReasonRun, usage_run: AccuracyRun) -> list[FindingKey]:
    """Return the findings whose stored reason was written from a prompt that has changed."""
    current: dict[FindingKey, str] = {}
    for sink, finding in golden_findings(usage_run):
        if finding is not None:
            current[sink_key(sink)] = reason_prompt_digest(finding)
    return sorted(
        {
            answer.key
            for arm in run.arms
            for answer in arm.answers
            if answer.prompt_sha256 and answer.prompt_sha256 != current.get(answer.key)
        }
    )


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: CompletionTransport | None = None,
    today: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Score the reasons of the golden findings against expected reasons."
    )
    parser.add_argument("--output", type=Path, default=None, help="Run file to write")
    parser.add_argument(
        "--live", action="store_true", help=f"Call a live model. Requires {LIVE_FLAG}=1."
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=DEFAULT_REASON_BUDGET_USD,
        help="Stop before this many US dollars are spent",
    )
    args = parser.parse_args(argv)
    environment = os.environ if env is None else env
    try:
        budget = validate_budget(args.budget_usd)
        reasons = load_reasons()
        usage_run = load_run(THIRD_RUN_PATH)
        check_reasons_cover(reasons, usage_run.keys())
        elsewhere = other_functions(reasons)
        same_call = load_guidance_run(SAME_CALL_RUN_PATH)
        if not args.live:
            for path in STORED_REASON_RUNS:
                stored = load_reason_run(path)
                print(path.name)
                print(format_scores(stored, usage_run, reasons, elsewhere, same_call=same_call))
            return 0
        if args.output is None:
            print("A live run needs --output, the run file to write.", file=sys.stderr)
            return 2
        output: Path = args.output.resolve()
        if environment.get(LIVE_FLAG, "") != "1":
            print(f"A live run requires {LIVE_FLAG}=1.", file=sys.stderr)
            return 2
        sender = transport if transport is not None else OpenAICompatibleClient.from_env()
        run = run_reasons(sender, usage_run, budget_usd=budget, today=today)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(render_run(run), encoding="utf-8")
        print(format_scores(run, usage_run, reasons, elsewhere, same_call=same_call))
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
