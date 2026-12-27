"""The reason measure: expected reasons, scoring, the rule, the stored runs and the command."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest
from evals.classification_accuracy import (
    THIRD_RUN_PATH,
    AccuracyRun,
    FindingKey,
    load_run,
    sink_key,
)
from evals.guidance_quality import (
    LIVE_FLAG,
    SAME_CALL_RUN_PATH,
    GuidanceQualityError,
    golden_findings,
    load_guidance_run,
)
from evals.reason_quality import (
    DEFAULT_REASON_BUDGET_USD,
    REASON_RUN_PATH,
    REASONS_PATH,
    SECOND_REASON_RUN_PATH,
    STORED_REASON_RUNS,
    ExpectedReason,
    ExpectedReasons,
    ReasonAnswer,
    ReasonArm,
    ReasonQualityError,
    ReasonRun,
    ReasonScore,
    check_reasons_cover,
    classifier_reasons,
    format_scores,
    load_reason_run,
    load_reasons,
    main,
    may_ship,
    other_functions,
    out_of_date,
    reasons_digest,
    render_run,
    run_reasons,
    same_call_reasons,
    score_reasons,
    step_reasons,
)
from pydantic import ValidationError

from corpus.index import load_findings_index
from llm.classifier import Completion, ModelRouterConfig
from llm.corpus_classifier import DEFAULT_INDEX, DEFAULT_MANIFEST, load_classified, plan_sinks
from llm.metered import BudgetExceededError
from llm.reason import (
    MAX_RATIONALE_CHARS,
    REASON_PROMPT_OPENING,
    check_reason,
    denies_an_account_check,
    kind_of,
)
from llm.sample_classifier import DEFAULT_OUTPUT as SAMPLE_ANSWERS
from llm.sample_classifier import plan_sample_sinks
from llm.stored_guidance import stored_finding
from schemas.audit_schema import CryptographicFinding
from tests.reason_answers import reason_for, reason_json

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "evals" / "guidance" / "README.md"
DIGEST = "c" * 64
# The expected reasons as they were committed before any call asked for a reason.
COMMITTED_SHA256 = "5381c959d39d1fb481a2211dc9c365e9709423cda746842f5ba3c2865b4a57a7"
KEY: FindingKey = ("Demo.sol", 5, "ecrecover")
GOOD = "In the function check, the line calls ecrecover to find who signed."


class FakeTransport:
    """Answer every reason prompt with a reason that names its call, and record what was sent."""

    def __init__(self, text: str | None = None, *, prompt_tokens: int = 900) -> None:
        self.text = text
        self.prompt_tokens = prompt_tokens
        self.calls: list[tuple[str, str]] = []

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        self.calls.append((model, prompt))
        text = reason_json(prompt) if self.text is None else json.dumps({"rationale": self.text})
        return Completion(text=text, prompt_tokens=self.prompt_tokens, completion_tokens=80)


@pytest.fixture(scope="module")
def reasons() -> ExpectedReasons:
    return load_reasons()


@pytest.fixture(scope="module")
def usage_run() -> AccuracyRun:
    return load_run(THIRD_RUN_PATH)


@pytest.fixture(scope="module")
def elsewhere(reasons: ExpectedReasons) -> dict[FindingKey, frozenset[str]]:
    return other_functions(reasons)


@pytest.fixture(scope="module")
def stored() -> ReasonRun:
    return load_reason_run()


@pytest.fixture(scope="module")
def second() -> ReasonRun:
    return load_reason_run(SECOND_REASON_RUN_PATH)


@pytest.fixture(scope="module")
def readme() -> str:
    return " ".join(README.read_text(encoding="utf-8").split())


# --- Expected reasons --------------------------------------------------------------------


def _point(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {"says": "A signature is verified.", "pattern": "signature"}
    payload.update(overrides)
    return payload


def _expected(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file": "Demo.sol",
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "names_call": r"\becrecover\b",
        "function": "check",
        "must_not": [_point()],
    }
    payload.update(overrides)
    return payload


def _reasons(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "written_on": "2026-12-23",
        "written_before_any_reason_call": True,
        "findings": [_expected()],
    }
    payload.update(overrides)
    return payload


def test_expected_reasons_round_trip_through_json() -> None:
    expected = ExpectedReasons.model_validate(_reasons())
    assert ExpectedReasons.model_validate_json(expected.model_dump_json()) == expected
    assert list(expected.by_key()) == [KEY]
    assert expected.by_key()[KEY].function == "check"


def test_what_a_reason_must_not_say_may_be_left_out() -> None:
    payload = _expected()
    del payload["must_not"]
    assert ExpectedReason.model_validate(payload).must_not == []
    assert len(ExpectedReason.model_validate(_expected()).must_not) == 1


def test_the_call_is_found_without_regard_to_case() -> None:
    expected = ExpectedReason.model_validate(_expected())
    assert expected.call_named_in("It calls ECRECOVER here.")
    assert expected.call_named_in("It calls `ecrecover`.")
    assert not expected.call_named_in("It recovers the signer.")
    assert not expected.call_named_in("The address is ecrecovered.")
    assert not expected.call_named_in("")


@pytest.mark.parametrize(
    "overrides",
    [
        {"file": "contracts/Demo.sol"},
        {"file": ""},
        {"line_number": 0},
        {"line_number": -1},
        {"line_number": "five"},
        {"matched_pattern": ""},
        {"names_call": ""},
        {"names_call": "("},
        {"names_call": "x" * 601},
        {"names_call": None},
        {"function": ""},
        {"function": "1check"},
        {"function": "check it"},
        {"function": "check()"},
        {"function": "c" * 81},
        {"function": None},
        {"must_not": [_point(pattern="(")]},
        {"must_not": [_point()] * 9},
        {"must_not": None},
        {"group": "KEY_ONLY"},
    ],
)
def test_a_bad_expected_reason_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ExpectedReason.model_validate(_expected(**overrides))


@pytest.mark.parametrize(
    "missing", ["file", "line_number", "matched_pattern", "names_call", "function"]
)
def test_an_expected_reason_needs_every_field(missing: str) -> None:
    payload = _expected()
    del payload[missing]
    with pytest.raises(ValidationError):
        ExpectedReason.model_validate(payload)


@pytest.mark.parametrize(
    "overrides",
    [
        {"written_on": "23 December 2026"},
        {"written_on": "2026-12-32"},
        {"written_on": ""},
        {"written_before_any_reason_call": "perhaps"},
        {"findings": []},
        {"findings": [_expected(), _expected()]},
        {"findings": None},
        {"groups": []},
    ],
)
def test_bad_expected_reasons_are_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ExpectedReasons.model_validate(_reasons(**overrides))


@pytest.mark.parametrize("missing", ["written_on", "written_before_any_reason_call", "findings"])
def test_expected_reasons_need_every_field(missing: str) -> None:
    payload = _reasons()
    del payload[missing]
    with pytest.raises(ValidationError):
        ExpectedReasons.model_validate(payload)


def test_load_reasons_reports_a_missing_or_bad_file(tmp_path: Path) -> None:
    with pytest.raises(ReasonQualityError, match="invalid expected reasons"):
        load_reasons(tmp_path / "none.json")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_reasons(findings=[])), encoding="utf-8")
    with pytest.raises(ReasonQualityError, match="invalid expected reasons"):
        load_reasons(bad)
    assert issubclass(ReasonQualityError, GuidanceQualityError)


def test_reasons_must_cover_exactly_the_findings() -> None:
    expected = ExpectedReasons.model_validate(_reasons())
    check_reasons_cover(expected, [KEY])
    for keys in ([], [KEY, ("Demo.sol", 6, "ecrecover")], [("Other.sol", 5, "ecrecover")]):
        with pytest.raises(ReasonQualityError, match="do not cover the findings"):
            check_reasons_cover(expected, keys)
    with pytest.raises(ReasonQualityError, match="do not cover the findings"):
        check_reasons_cover(expected, [KEY, KEY])


def test_the_committed_reasons_cover_the_golden_findings(
    reasons: ExpectedReasons, usage_run: AccuracyRun
) -> None:
    check_reasons_cover(reasons, usage_run.keys())
    assert len(reasons.findings) == 20
    assert reasons.written_before_any_reason_call is True
    assert reasons.written_on == "2026-12-23"
    guarded = [finding for finding in reasons.findings if finding.must_not]
    assert {finding.file for finding in guarded} == {
        "BLS12Verifier.sol",
        "Groth16Verifier.sol",
        "Modexp.sol",
    }
    assert len(guarded) == 6


def test_the_committed_reasons_are_the_ones_written_before_any_call(
    stored: ReasonRun, tmp_path: Path
) -> None:
    """Both runs record this digest, so a later edit of the file would be seen here."""
    assert reasons_digest() == COMMITTED_SHA256
    assert reasons_digest() == hashlib.sha256(REASONS_PATH.read_bytes()).hexdigest()
    assert stored.reasons_sha256 == COMMITTED_SHA256
    assert load_guidance_run(SAME_CALL_RUN_PATH).reasons_sha256 == COMMITTED_SHA256
    other = tmp_path / "reasons.json"
    other.write_bytes(REASONS_PATH.read_bytes() + b" ")
    assert reasons_digest(other) != COMMITTED_SHA256


def test_other_functions_leave_out_the_line_s_own_function_and_what_the_line_names(
    reasons: ExpectedReasons, elsewhere: dict[FindingKey, frozenset[str]]
) -> None:
    assert set(elsewhere) == set(reasons.by_key())
    assert elsewhere[("ECDSA.sol", 148, "ecrecover")] == {"recover", "_throwError"}
    in_verify = elsewhere[("P256.sol", 63, "verifySolidity")]
    assert "verifySolidity" not in in_verify and "verify" not in in_verify
    assert {"verifyNative", "recovery"} <= in_verify
    assert elsewhere[("CompatibilityFallbackHandler.sol", 9, "ecrecover")] == frozenset()


def test_other_functions_refuse_reasons_for_other_findings(reasons: ExpectedReasons) -> None:
    fewer = ExpectedReasons.model_validate(
        {**reasons.model_dump(), "findings": [reasons.findings[0].model_dump()]}
    )
    with pytest.raises(ReasonQualityError, match="do not cover the findings"):
        other_functions(fewer)
    more = ExpectedReasons.model_validate(
        {
            **reasons.model_dump(),
            "findings": [finding.model_dump() for finding in reasons.findings] + [_expected()],
        }
    )
    with pytest.raises(ReasonQualityError, match="do not cover the findings"):
        other_functions(more)


# --- Scoring -----------------------------------------------------------------------------


def _two() -> ExpectedReasons:
    return ExpectedReasons.model_validate(
        _reasons(
            findings=[
                _expected(),
                _expected(line_number=9, function="other", must_not=[]),
            ]
        )
    )


OTHER: FindingKey = ("Demo.sol", 9, "ecrecover")
ELSEWHERE = {KEY: {"other", "later"}, OTHER: {"check"}}


def test_scoring_counts_each_thing_a_reason_does() -> None:
    texts = {
        KEY: GOOD,
        OTHER: "The line calls ecrecover in the function check, where a signature is verified.",
    }
    assert score_reasons(texts, _two(), ELSEWHERE) == ReasonScore(
        findings=2,
        written=2,
        call_named=2,
        right_function=1,
        wrong_function=1,
        checked_must_not=1,
        must_not_said=0,
    )


def test_scoring_counts_what_must_not_be_said_only_where_it_is_checked() -> None:
    said = "In the function check, ecrecover is called and a signature is verified."
    score = score_reasons({KEY: said, OTHER: said}, _two(), ELSEWHERE)
    assert (score.checked_must_not, score.must_not_said) == (1, 1)
    assert (score.right_function, score.wrong_function) == (1, 1)


def test_a_reason_that_names_both_functions_counts_as_right_and_as_wrong() -> None:
    text = "In the function check, the line calls ecrecover, as the later function does."
    score = score_reasons({KEY: text}, _two(), ELSEWHERE)
    assert (score.right_function, score.wrong_function) == (1, 1)


def test_a_finding_with_no_reason_names_nothing() -> None:
    for texts in ({}, {KEY: "", OTHER: ""}):
        score = score_reasons(texts, _two(), ELSEWHERE)
        assert score == ReasonScore(
            findings=2,
            written=0,
            call_named=0,
            right_function=0,
            wrong_function=0,
            checked_must_not=1,
            must_not_said=0,
        )


def test_a_finding_with_no_other_functions_listed_cannot_be_placed_wrongly() -> None:
    text = "In the function other, the line calls ecrecover."
    assert score_reasons({KEY: text}, _two(), {}).wrong_function == 0
    assert score_reasons({KEY: text}, _two(), ELSEWHERE).wrong_function == 1


def test_scoring_refuses_a_reason_for_a_finding_with_nothing_expected() -> None:
    with pytest.raises(ReasonQualityError, match="nothing expected of it"):
        score_reasons({("Other.sol", 1, "ecrecover"): GOOD}, _two(), ELSEWHERE)


def _score(**overrides: int) -> ReasonScore:
    fields = {
        "findings": 20,
        "written": 20,
        "call_named": 16,
        "right_function": 19,
        "wrong_function": 0,
        "checked_must_not": 6,
        "must_not_said": 0,
    }
    fields.update(overrides)
    return ReasonScore(**fields)


def test_reasons_may_ship_only_when_every_part_of_the_rule_holds() -> None:
    old = _score(call_named=15, right_function=18, wrong_function=1)
    assert may_ship(_score(), old)
    assert may_ship(_score(call_named=20, right_function=20), old)
    assert not may_ship(_score(call_named=15), old)
    assert not may_ship(_score(right_function=18), old)
    assert not may_ship(_score(wrong_function=1), old)
    assert not may_ship(_score(must_not_said=1), old)
    assert not may_ship(_score(written=19), old)
    # Written for every finding, whatever the old reasons were written for.
    assert not may_ship(_score(written=19), _score(call_named=0, right_function=0, written=10))
    assert not may_ship(old, old)


# --- A stored run ------------------------------------------------------------------------


def _answer(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file": "Demo.sol",
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "routed": True,
        "rationale": GOOD,
        "prompt_sha256": DIGEST,
    }
    payload.update(overrides)
    return payload


def _failure(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file": "Demo.sol",
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "routed": True,
        "failure": "ReasonError: no acceptable reason after 3 attempts",
    }
    payload.update(overrides)
    return payload


def _arm(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "model": "gpt-4o",
        "calls": 1,
        "prompt_tokens": 900,
        "completion_tokens": 80,
        "cost_usd": 0.003,
        "answers": [_answer()],
    }
    payload.update(overrides)
    return payload


def _run(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "run_on": "2026-12-23",
        "usage_from": "third_run.json",
        "usage_prompts_sha256": DIGEST,
        "reasons_sha256": DIGEST,
        "arms": [
            _arm(model="gpt-4o-mini", answers=[_answer(routed=False)]),
            _arm(),
        ],
    }
    payload.update(overrides)
    return payload


def test_an_answer_and_a_failure_are_read() -> None:
    assert ReasonAnswer.model_validate(_answer()).key == KEY
    failure = ReasonAnswer.model_validate(_failure())
    assert (failure.rationale, failure.prompt_sha256) == ("", "")
    assert ReasonAnswer.model_validate(_answer(rationale="r" * MAX_RATIONALE_CHARS))


@pytest.mark.parametrize(
    "payload",
    [
        _answer(failure="ReasonError: it failed as well"),
        _answer(rationale="", prompt_sha256=""),
        _answer(prompt_sha256=""),
        _failure(prompt_sha256=DIGEST),
        _answer(rationale="r" * (MAX_RATIONALE_CHARS + 1)),
        _answer(rationale="two\nlines"),
        _answer(rationale="hidden\u202e"),
        _answer(rationale=" padded"),
        _answer(prompt_sha256="C" * 64),
        _answer(prompt_sha256="c" * 63),
        _answer(file="contracts/Demo.sol"),
        _answer(line_number=0),
        _answer(line_number=-1),
        _answer(matched_pattern=""),
        _failure(failure="f" * 201),
        _failure(failure="two\nlines"),
        _answer(migration_guidance="Signers move to a contract."),
        _answer(routed=None),
    ],
)
def test_a_bad_answer_is_refused(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ReasonAnswer.model_validate(payload)


def test_an_answer_needs_routed() -> None:
    payload = _answer()
    del payload["routed"]
    with pytest.raises(ValidationError):
        ReasonAnswer.model_validate(payload)


@pytest.mark.parametrize(
    "overrides",
    [
        {"model": "gpt 4o"},
        {"model": ""},
        {"calls": -1},
        {"prompt_tokens": -1},
        {"completion_tokens": -1},
        {"cost_usd": -0.01},
        {"cost_usd": 5.01},
        {"answers": []},
        {"extra": 1},
    ],
)
def test_a_bad_arm_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ReasonArm.model_validate(_arm(**overrides))


def test_a_run_round_trips_through_its_stored_form(tmp_path: Path) -> None:
    run = ReasonRun.model_validate(_run())
    path = tmp_path / "run.json"
    path.write_text(render_run(run), encoding="utf-8")
    assert load_reason_run(path) == run
    assert render_run(run).endswith("}\n")
    assert run.calls == 2 and run.cost_usd == pytest.approx(0.006)
    assert run.arm_of("gpt-4o").answers[0].routed is True
    with pytest.raises(ReasonQualityError, match="no arm of gpt-5"):
        run.arm_of("gpt-5")


@pytest.mark.parametrize(
    "overrides",
    [
        {"run_on": "yesterday"},
        {"usage_from": "../third_run.json"},
        {"usage_from": "third_run.txt"},
        {"usage_prompts_sha256": "c" * 63},
        {"reasons_sha256": ""},
        {"reasons_sha256": "C" * 64},
        {"arms": []},
        {"arms": [_arm(model=f"model-{number}") for number in range(5)]},
        {"arms": [_arm(), _arm()]},
        {"arms": [_arm(answers=[_answer(), _answer()])]},
        {
            "arms": [
                _arm(model="gpt-4o-mini", answers=[_answer(line_number=6)]),
                _arm(),
            ]
        },
        {"arms": [_arm(model="gpt-4o-mini"), _arm()]},
        {
            "arms": [
                _arm(model="gpt-4o-mini", answers=[_answer(routed=False)]),
                _arm(answers=[_answer(routed=False)]),
            ]
        },
        {"extra": 1},
    ],
)
def test_a_bad_run_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ReasonRun.model_validate(_run(**overrides))


@pytest.mark.parametrize(
    "missing", ["run_on", "usage_from", "usage_prompts_sha256", "reasons_sha256", "arms"]
)
def test_a_run_needs_every_field(missing: str) -> None:
    payload = _run()
    del payload[missing]
    with pytest.raises(ValidationError):
        ReasonRun.model_validate(payload)


def test_load_run_reports_a_missing_or_bad_file(tmp_path: Path) -> None:
    with pytest.raises(ReasonQualityError, match="invalid stored run none.json"):
        load_reason_run(tmp_path / "none.json")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_run(arms=[])), encoding="utf-8")
    with pytest.raises(ReasonQualityError, match="invalid stored run bad.json"):
        load_reason_run(bad)


# --- The stored runs ---------------------------------------------------------------------

# (call named, right function, wrong function, must-not said, written)
CLASSIFIER = (15, 18, 1, 0, 20)
SAME_CALL = {"gpt-4o-mini": (20, 18, 0, 0, 20), "gpt-4o": (18, 18, 0, 0, 18)}
OWN_CALL = {"gpt-4o-mini": (20, 20, 0, 6, 20), "gpt-4o": (20, 20, 0, 5, 20)}
CHANGED_PROMPT = {"gpt-4o-mini": (18, 18, 0, 0, 18), "gpt-4o": (20, 20, 0, 0, 20)}
# The golden lines that are function headers: the line defines what was matched on it.
HEADERS: list[FindingKey] = [
    ("P256.sol", 61, "P256.verify"),
    ("P256.sol", 72, "verifyNative"),
    ("P256.sol", 102, "verifySolidity"),
    ("P256.sol", 126, "P256.recovery"),
]


def _numbers(score: ReasonScore) -> tuple[int, int, int, int, int]:
    assert score.findings == 20 and score.checked_must_not == 6
    return (
        score.call_named,
        score.right_function,
        score.wrong_function,
        score.must_not_said,
        score.written,
    )


def _row(name: str, numbers: tuple[int, int, int, int, int]) -> str:
    named, right, wrong, said, written = numbers
    return f"| {name} | {named} of 20 | {right} | {wrong} | {said} of 6 | {written} |"


def test_the_classification_call_s_reasons_score_what_the_write_up_says(
    reasons: ExpectedReasons,
    usage_run: AccuracyRun,
    elsewhere: dict[FindingKey, frozenset[str]],
    readme: str,
) -> None:
    score = score_reasons(classifier_reasons(usage_run), reasons, elsewhere)
    assert _numbers(score) == CLASSIFIER
    assert _row("Classification call, as routed", CLASSIFIER) in readme


def test_the_same_call_run_s_reasons_score_what_the_write_up_says(
    reasons: ExpectedReasons, elsewhere: dict[FindingKey, frozenset[str]], readme: str
) -> None:
    run = load_guidance_run(SAME_CALL_RUN_PATH)
    for model, numbers in SAME_CALL.items():
        score = score_reasons(same_call_reasons(run, model), reasons, elsewhere)
        assert _numbers(score) == numbers, model
        assert _row(f"In the guidance call, {model}", numbers) in readme
    with pytest.raises(ReasonQualityError, match="no arm of gpt-5"):
        same_call_reasons(run, "gpt-5")


def test_the_stored_run_scores_what_the_write_up_says(
    stored: ReasonRun,
    reasons: ExpectedReasons,
    elsewhere: dict[FindingKey, frozenset[str]],
    readme: str,
) -> None:
    assert [arm.model for arm in stored.arms] == ["gpt-4o-mini", "gpt-4o"]
    for model, numbers in OWN_CALL.items():
        score = score_reasons(step_reasons(stored.arm_of(model).answers), reasons, elsewhere)
        assert _numbers(score) == numbers, model
        assert _row(f"In a call of its own, {model}", numbers) in readme
    assert [arm.calls for arm in stored.arms] == [20, 21]
    assert stored.calls == 41
    assert stored.cost_usd == pytest.approx(0.049750)
    same_call = load_guidance_run(SAME_CALL_RUN_PATH)
    assert same_call.calls == 47 and same_call.cost_usd == pytest.approx(0.099612)
    assert round(stored.cost_usd + same_call.cost_usd, 4) == 0.1494


def test_neither_run_meets_the_rule_and_the_write_up_says_so(
    stored: ReasonRun,
    reasons: ExpectedReasons,
    usage_run: AccuracyRun,
    elsewhere: dict[FindingKey, frozenset[str]],
    readme: str,
) -> None:
    old = score_reasons(classifier_reasons(usage_run), reasons, elsewhere)
    same_call = load_guidance_run(SAME_CALL_RUN_PATH)
    for model in ("gpt-4o-mini", "gpt-4o"):
        own = score_reasons(step_reasons(stored.arm_of(model).answers), reasons, elsewhere)
        assert not may_ship(own, old)
        assert not may_ship(
            score_reasons(same_call_reasons(same_call, model), reasons, elsewhere), old
        )
    for sentence in (
        "## The reason: measured three times, not shipped",
        "so the reasons on the site are still the classification call's.",
        "The issue allowed one more measurement after the first, and no third.",
        "full mode and the stored answers are as they were.",
        "The pattern cannot tell a denial from a claim",
    ):
        assert sentence in readme, sentence


def test_what_the_write_up_says_was_read_by_hand_holds_for_the_stored_texts(
    stored: ReasonRun, reasons: ExpectedReasons, readme: str
) -> None:
    """The five must-not hits of the model that would ship are denials, and ten texts carry one."""
    want = reasons.by_key()
    answers = stored.arm_of("gpt-4o").answers
    hits = [
        answer.rationale
        for answer in answers
        if any(point.found_in(answer.rationale) for point in want[answer.key].must_not)
    ]
    denial = re.compile(r"\bwithout [^.]*\bsignature\b")
    assert len(hits) == 5 and all(denial.search(text) for text in hits)
    assert sum(bool(denial.search(answer.rationale)) for answer in answers) == 10
    assert "repeated it at the end of 10 of its 20 reasons" in readme
    assert "none of those five says a signature is verified" in readme


DENIAL = "it says what the line does not check, which the reader is already shown"
NO_KIND = "it does not say what kind of cryptography is on the line"


def _golden(usage_run: AccuracyRun) -> dict[FindingKey, CryptographicFinding]:
    found: dict[FindingKey, CryptographicFinding] = {}
    for sink, finding in golden_findings(usage_run):
        assert finding is not None
        found[sink_key(sink)] = finding
    return found


def test_the_run_of_issue_218_is_of_an_earlier_prompt_and_today_s_checks_refuse_half_of_it(
    stored: ReasonRun, usage_run: AccuracyRun
) -> None:
    """The prompt and the checks changed for the third measurement, after this run was read.

    The prompt changed for the 13 findings it now states a kind of cryptography for.
    Today's checks refuse the denial a reader found in 10 of gpt-4o's 20 reasons, and
    the reasons that do not say what kind of cryptography the line uses.
    """
    assert stored.usage_from == THIRD_RUN_PATH.name
    assert stored.usage_prompts_sha256 == usage_run.prompts_sha256
    findings = _golden(usage_run)
    with_kind = sorted(key for key, finding in findings.items() if kind_of(finding) is not None)
    assert len(with_kind) == 13
    assert out_of_date(stored, usage_run) == with_kind
    refused: dict[str, tuple[int, int, int]] = {}
    for arm in stored.arms:
        assert all(answer.failure == "" for answer in arm.answers)
        problems = [check_reason(answer.rationale, findings[answer.key]) for answer in arm.answers]
        assert all(set(found) <= {DENIAL} or with_no_kind(found) for found in problems)
        refused[arm.model] = (
            sum(bool(found) for found in problems),
            sum(DENIAL in found for found in problems),
            sum(with_no_kind(found) for found in problems),
        )
    assert refused == {"gpt-4o-mini": (12, 12, 9), "gpt-4o": (11, 10, 9)}


def with_no_kind(problems: list[str]) -> bool:
    """Return whether a reason was refused for not naming its kind, and for nothing but
    that and the denial."""
    kinds = [problem for problem in problems if problem.startswith(NO_KIND)]
    return len(kinds) == 1 and set(problems) - set(kinds) <= {DENIAL}


def test_a_run_from_another_prompt_is_out_of_date(usage_run: AccuracyRun) -> None:
    run = run_reasons(FakeTransport(), usage_run, today="2027-01-02")
    assert out_of_date(run, usage_run) == []
    payload = json.loads(render_run(run))
    payload["arms"][0]["answers"][0]["prompt_sha256"] = DIGEST
    changed = ReasonRun.model_validate(payload)
    first = changed.arms[0].answers[0].key
    assert out_of_date(changed, usage_run) == [first]


def test_format_scores_names_every_arm_and_the_verdict(
    stored: ReasonRun,
    reasons: ExpectedReasons,
    usage_run: AccuracyRun,
    elsewhere: dict[FindingKey, frozenset[str]],
) -> None:
    same_call = load_guidance_run(SAME_CALL_RUN_PATH)
    text = format_scores(stored, usage_run, reasons, elsewhere, same_call=same_call)
    lines = text.splitlines()
    assert lines[0] == "run of 2026-12-23: 41 calls, $0.0497"
    assert lines[1].startswith(
        "  the classification call (full mode, as routed): names the call for 15 of 20; "
        "places the line in the right function for 18, in a wrong one for 1; says what it "
        "must not on 0 of the 6 checked; written for 20 of 20"
    )
    assert "  in the guidance call, gpt-4o (did not ship): names the call for 18 of 20" in text
    assert "  the reason step, gpt-4o-mini: names the call for 20 of 20" in text
    assert "must not on 5 of the 6 checked" in lines[-2]
    assert lines[-1] == (
        "  gpt-4o would write the reasons that ship: its scores do not meet the rule"
    )
    assert len(lines) == 7
    without = format_scores(stored, usage_run, reasons, elsewhere)
    assert "in the guidance call" not in without and len(without.splitlines()) == 5


def test_the_verdict_is_on_the_arm_of_the_router_s_reasoning_model(
    reasons: ExpectedReasons, usage_run: AccuracyRun, elsewhere: dict[FindingKey, frozenset[str]]
) -> None:
    run = run_reasons(FakeTransport(), usage_run, today="2027-01-02")
    swapped = ModelRouterConfig(fast_model="gpt-4o", reasoning_model="gpt-4o-mini")
    text = format_scores(run, usage_run, reasons, elsewhere, router=swapped)
    # A stand-in's reasons name no function, so its scores cannot meet the rule.
    assert text.splitlines()[-1] == (
        "  gpt-4o-mini would write the reasons that ship: its scores do not meet the rule"
    )
    absent = ModelRouterConfig(fast_model="gpt-4o", reasoning_model="gpt-5")
    with pytest.raises(ReasonQualityError, match="no arm of gpt-5"):
        format_scores(run, usage_run, reasons, elsewhere, router=absent)


# --- Running -----------------------------------------------------------------------------


def test_a_run_asks_each_model_once_for_each_finding(usage_run: AccuracyRun) -> None:
    transport = FakeTransport()
    run = run_reasons(transport, usage_run, today="2027-01-02")
    assert run.run_on == "2027-01-02" and run.usage_from == "third_run.json"
    assert run.reasons_sha256 == COMMITTED_SHA256
    assert [arm.model for arm in run.arms] == ["gpt-4o-mini", "gpt-4o"]
    assert [arm.calls for arm in run.arms] == [20, 20]
    assert len(transport.calls) == 40
    assert all(prompt.startswith(REASON_PROMPT_OPENING) for _, prompt in transport.calls)
    assert all(str(Path.home()) not in prompt for _, prompt in transport.calls)
    for arm in run.arms:
        for answer, (_, prompt) in zip(arm.answers, transport.calls[:20], strict=True):
            assert answer.rationale == reason_for(prompt)
    assert run.arms[1].cost_usd > run.arms[0].cost_usd > 0
    assert sum(answer.routed for arm in run.arms for answer in arm.answers) == 20
    assert out_of_date(run, usage_run) == []
    assert ReasonRun.model_validate_json(render_run(run)) == run


def test_a_run_records_the_digest_of_the_reasons_file_it_is_given(
    usage_run: AccuracyRun, tmp_path: Path
) -> None:
    other = tmp_path / "reasons.json"
    other.write_bytes(REASONS_PATH.read_bytes() + b"\n")
    run = run_reasons(FakeTransport(), usage_run, reasons_path=other)
    assert run.reasons_sha256 == hashlib.sha256(other.read_bytes()).hexdigest()
    assert run.reasons_sha256 != COMMITTED_SHA256


def test_a_run_records_a_finding_no_reason_was_accepted_for(usage_run: AccuracyRun) -> None:
    transport = FakeTransport("The scanner says that nothing has to be said about this line.")
    run = run_reasons(transport, usage_run, budget_usd=2.0)
    assert len(transport.calls) == 2 * 20 * 3
    for arm in run.arms:
        assert arm.calls == 60
        for answer in arm.answers:
            assert answer.rationale == "" and answer.prompt_sha256 == ""
            assert answer.failure.startswith("ReasonError: no acceptable reason after 3")


def test_a_run_that_reaches_the_budget_returns_nothing(usage_run: AccuracyRun) -> None:
    with pytest.raises(BudgetExceededError):
        run_reasons(FakeTransport(prompt_tokens=40_000), usage_run, budget_usd=0.01)


def test_a_run_needs_two_models_with_prices(usage_run: AccuracyRun) -> None:
    transport = FakeTransport()
    same = ModelRouterConfig(fast_model="gpt-4o", reasoning_model="gpt-4o")
    with pytest.raises(ReasonQualityError, match="two different models"):
        run_reasons(transport, usage_run, router=same)
    unpriced = ModelRouterConfig(fast_model="gpt-4o-mini", reasoning_model="unpriced-model")
    with pytest.raises(Exception, match="unpriced-model"):
        run_reasons(transport, usage_run, router=unpriced)
    assert transport.calls == []


@pytest.mark.parametrize("budget", [0.0, -1.0, 5.01, float("nan")])
def test_a_run_refuses_a_budget_that_is_not_allowed(usage_run: AccuracyRun, budget: float) -> None:
    transport = FakeTransport()
    with pytest.raises(ValueError):
        run_reasons(transport, usage_run, budget_usd=budget)
    assert transport.calls == []


def test_a_run_sends_every_prompt_through_the_path_guard(
    usage_run: AccuracyRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evals import reason_quality

    from llm.corpus_classifier import LocalPathError, PathGuardTransport

    def guard(sender: object) -> PathGuardTransport:
        return PathGuardTransport(sender, forbidden=(REASON_PROMPT_OPENING,))  # type: ignore[arg-type]

    monkeypatch.setattr(reason_quality, "PathGuardTransport", guard)
    transport = FakeTransport()
    with pytest.raises(LocalPathError):
        run_reasons(transport, usage_run)
    assert transport.calls == []


# --- The command -------------------------------------------------------------------------


def test_command_prints_the_stored_run_and_makes_no_call(
    capsys: pytest.CaptureFixture[str],
) -> None:
    transport = FakeTransport()
    assert main([], env={LIVE_FLAG: "1"}, transport=transport) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"{REASON_RUN_PATH.name}\nrun of 2026-12-23: 41 calls, $0.0497\n")
    assert out.count("in the guidance call, gpt-4o (did not ship)") == 2
    first, _, last = out.partition(f"{SECOND_REASON_RUN_PATH.name}\n")
    assert first.rstrip().endswith("its scores do not meet the rule")
    assert last.startswith("run of 2026-12-23: 49 calls, $0.0498\n")
    assert last.rstrip().endswith(
        "gpt-4o would write the reasons that ship: its scores meet the rule"
    )
    assert [line for line in out.splitlines() if line.endswith(".json")] == [
        path.name for path in STORED_REASON_RUNS
    ]
    assert transport.calls == []


def test_command_needs_an_output_file_and_both_switches_for_a_live_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    transport = FakeTransport()
    assert main(["--live"], env={LIVE_FLAG: "1"}, transport=transport) == 2
    assert "A live run needs --output" in capsys.readouterr().err
    output = tmp_path / "run.json"
    for env in ({}, {LIVE_FLAG: "0"}, {"PQC_LIVE_LLM_CLASSIFY": "1"}):
        assert main(["--live", "--output", str(output)], env=env, transport=transport) == 2
        assert f"A live run requires {LIVE_FLAG}=1." in capsys.readouterr().err
    assert transport.calls == [] and not output.exists()


def test_command_writes_a_live_run_and_prints_its_scores(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "nested" / "run.json"
    transport = FakeTransport()
    code = main(
        ["--live", "--output", str(output)],
        env={LIVE_FLAG: "1"},
        transport=transport,
        today="2027-01-02",
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "run of 2027-01-02: 40 calls" in out and "Wrote run.json" in out
    assert "the reason step, gpt-4o: names the call for 20 of 20" in out
    assert load_reason_run(output).calls == 40
    assert str(Path.home()) not in output.read_text(encoding="utf-8")


def test_command_writes_nothing_when_the_budget_is_reached(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "run.json"
    code = main(
        ["--live", "--output", str(output), "--budget-usd", "0.01"],
        env={LIVE_FLAG: "1"},
        transport=FakeTransport(prompt_tokens=40_000),
    )
    assert code == 1
    assert "The budget was reached. No run was written." in capsys.readouterr().err
    assert not output.exists()


@pytest.mark.parametrize("budget", ["0", "-1", "5.01"])
def test_command_refuses_a_budget_that_is_not_allowed(
    tmp_path: Path, budget: str, capsys: pytest.CaptureFixture[str]
) -> None:
    transport = FakeTransport()
    args = ["--live", "--output", str(tmp_path / "run.json"), "--budget-usd", budget]
    assert main(args, env={LIVE_FLAG: "1"}, transport=transport) == 2
    assert capsys.readouterr().err
    assert transport.calls == []


def test_the_default_budget_covers_a_run_with_room(stored: ReasonRun) -> None:
    assert DEFAULT_REASON_BUDGET_USD == 0.15
    assert stored.cost_usd * 2 < DEFAULT_REASON_BUDGET_USD


# --- The reasons the site shows ----------------------------------------------------------


def test_the_checks_refuse_as_many_stored_reasons_as_the_write_up_says(readme: str) -> None:
    """No call is made: the stored reasons of the classification call are checked as they are."""
    kinds: dict[str, int] = {}
    total = refused = refused_before = 0
    passes = (
        (plan_sinks(DEFAULT_MANIFEST, load_findings_index(DEFAULT_INDEX)), load_classified()),
        (plan_sample_sinks(), load_classified(SAMPLE_ANSWERS)),
    )
    for planned, answers in passes:
        by_id = {entry.finding_id: entry for entry in answers.classifications}
        for item in planned:
            entry = by_id.get(item.finding_id)
            if entry is None:
                continue
            problems = check_reason(entry.rationale, stored_finding(item, entry))
            total += 1
            refused += bool(problems)
            refused_before += any(
                not problem.startswith(NO_KIND) and problem != DENIAL for problem in problems
            )
            for problem in problems:
                kind = problem.split(",")[0].split(":")[0]
                kinds[kind] = kinds.get(kind, 0) + 1
    # Three samples added in issue #232 are tracked findings shown a second time. None of
    # their reasons is refused, and the write-up counts the 65 there were when it was written.
    assert (total, refused, refused_before) == (65 + 3, 35, 25)
    assert kinds == {
        "it does not name what is on the line": 17,
        "it names a function that starts below the line": 7,
        "it says a signature is checked": 1,
        NO_KIND: 16,
    }
    assert "Of the 65 reasons the site shows, it refused 25 as the checks stood then." in readme
    assert (
        "17 do not name what the scanner matched, 7 place the line in a function that starts "
        "below it, and 1 says a signature is verified where the scanner found a point "
        "multiplication." in readme
    )
    assert (
        "With the two checks added since, it refuses 35: 10 more do not say what kind of "
        "cryptography the line uses, which makes a reason vague and not wrong." in readme
    )


def test_the_project_readme_says_the_reason_did_not_ship_and_gives_the_same_numbers() -> None:
    text = " ".join((REPO_ROOT / "README.md").read_text(encoding="utf-8").split())
    for sentence in (
        "**The reason shown above the guidance is the classification call's, except where a "
        "check finds it false.**",
        "Each of the 8 reasons they refuse was read against its file. 7 are false. 1 is true: "
        "`WebAuthn.sol` line 142 is in a function `verify` whose header is above the quoted "
        "source, and an overload of the same name starts below the line",
        "For those the site shows the scanner's own note on the line, written with no model, "
        "and says so: 6 on the Findings page, and on the Auditor page the same line as one of "
        "the 6 (`python -m llm.stored_reasons`, which makes no call).",
        "The model's sentence stays in the stored file.",
        "the rule was not met, so nothing was switched on.",
        "name what the scanner matched for 15 findings and place the line in the right "
        "function for 18 and in a wrong one for 1.",
        "did both for all 20.",
        "on 5 of 6.",
        "measured three times against a rule fixed beforehand, and the rule was not met, so "
        "nothing was switched on.",
        "A third run, with that denial refused and the kind of cryptography stated, met every "
        "score and failed a reading by hand that its rule also asked for: on the four lines "
        "that are function headers, the reason says the line calls what it defines.",
        "run over the 65 stored reasons they refuse 35: 17 do not name what the scanner "
        "matched, 7 place the line in a function that starts below it, 1 says a signature is "
        "verified where the scanner found a point multiplication, and 10 more only fail to say "
        "what kind of cryptography the line uses.",
    ):
        assert sentence in text, sentence
    assert (CLASSIFIER[0], CLASSIFIER[1], CLASSIFIER[2]) == (15, 18, 1)
    assert OWN_CALL["gpt-4o"] == (20, 20, 0, 5, 20)
    assert len(HEADERS) == 4


def test_full_mode_and_the_stored_answers_do_not_use_the_reason_step() -> None:
    """Nothing was switched on: no model writes a reason outside the measure.

    ``llm.stored_reasons`` imports the step's module for one check, which it runs over
    the stored reasons without a call.
    """
    users = sorted(
        path.relative_to(REPO_ROOT).as_posix()
        for folder in ("src", "evals")
        for path in (REPO_ROOT / folder).rglob("*.py")
        if re.search(r"^(from|import) llm\.reason\b", path.read_text(encoding="utf-8"), re.M)
    )
    assert users == ["evals/reason_quality.py", "src/llm/stored_reasons.py"]
    marker = (REPO_ROOT / "src" / "llm" / "stored_reasons.py").read_text(encoding="utf-8")
    assert re.findall(r"^from llm\.reason import (.+)$", marker, re.M) == ["false_statements"]
    step = (REPO_ROOT / "src" / "llm" / "reason.py").read_text(encoding="utf-8")
    assert "**Full mode does not use this step yet.**" in step


# --- Added after seeded faults -------------------------------------------------------------


def test_a_run_refuses_one_model_twice_even_when_the_routing_fits() -> None:
    twice = _run(arms=[_arm(answers=[_answer(routed=False)]), _arm()])
    with pytest.raises(ValidationError, match="a model is run twice"):
        ReasonRun.model_validate(twice)


def test_a_finding_with_no_reason_names_nothing_even_for_a_pattern_that_matches_nothing() -> None:
    expected = ExpectedReasons.model_validate(
        _reasons(findings=[_expected(names_call="x*", must_not=[_point(pattern="y*")])])
    )
    assert score_reasons({KEY: ""}, expected, {}).call_named == 0
    assert score_reasons({KEY: ""}, expected, {}).must_not_said == 0
    assert score_reasons({}, expected, {}).call_named == 0
    assert score_reasons({KEY: "anything"}, expected, {}).call_named == 1


def test_a_function_s_name_used_as_a_plain_word_does_not_place_the_line() -> None:
    plain = "The line calls ecrecover to check who signed the hash."
    assert score_reasons({KEY: plain}, _two(), ELSEWHERE).right_function == 0
    assert score_reasons({KEY: GOOD}, _two(), ELSEWHERE).right_function == 1


def test_a_run_marks_each_finding_as_routed_to_the_model_the_router_chooses(
    usage_run: AccuracyRun, stored: ReasonRun
) -> None:
    run = run_reasons(FakeTransport(), usage_run)
    for made, kept in zip(run.arms, stored.arms, strict=True):
        assert [answer.routed for answer in made.answers] == [
            answer.routed for answer in kept.answers
        ]
    to_small = sum(answer.routed for answer in run.arms[0].answers)
    assert 0 < to_small < 20


def test_command_refuses_expected_reasons_that_do_not_cover_the_findings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from evals import reason_quality

    one = ExpectedReasons.model_validate(_reasons())
    monkeypatch.setattr(reason_quality, "load_reasons", lambda: one)
    monkeypatch.setattr(reason_quality, "other_functions", lambda reasons: {})
    transport = FakeTransport()
    assert main([], env={LIVE_FLAG: "1"}, transport=transport) == 2
    assert "the expected reasons do not cover the findings" in capsys.readouterr().err
    assert transport.calls == []


# --- The third measurement (issue #222) ----------------------------------------------------


def test_the_stored_runs_of_the_step_are_the_two_in_the_order_they_were_made() -> None:
    assert STORED_REASON_RUNS == (REASON_RUN_PATH, SECOND_REASON_RUN_PATH)
    assert [path.name for path in STORED_REASON_RUNS] == [
        "reason_run.json",
        "second_reason_run.json",
    ]


def test_the_third_measurement_scores_what_the_write_up_says(
    second: ReasonRun,
    reasons: ExpectedReasons,
    elsewhere: dict[FindingKey, frozenset[str]],
    readme: str,
) -> None:
    assert [arm.model for arm in second.arms] == ["gpt-4o-mini", "gpt-4o"]
    for model, numbers in CHANGED_PROMPT.items():
        score = score_reasons(step_reasons(second.arm_of(model).answers), reasons, elsewhere)
        assert _numbers(score) == numbers, model
        assert _row(f"In a call of its own, changed prompt, {model}", numbers) in readme
    # gpt-4o needed one attempt for each finding. gpt-4o-mini used all three for two.
    assert [arm.calls for arm in second.arms] == [29, 20]
    assert "all 20 accepted at the first attempt" in readme
    failed = [answer for answer in second.arm_of("gpt-4o-mini").answers if answer.failure]
    assert [answer.key for answer in failed] == [HEADERS[0], HEADERS[1]]
    assert all("it says what the line does not check" in answer.failure for answer in failed)
    assert "gpt-4o-mini had two reasons refused three times each for the denial." in readme


def test_the_third_measurement_used_the_expected_reasons_as_first_committed(
    second: ReasonRun, stored: ReasonRun
) -> None:
    assert second.reasons_sha256 == COMMITTED_SHA256 == stored.reasons_sha256
    assert reasons_digest() == COMMITTED_SHA256


def test_the_third_measurement_was_written_from_today_s_prompt_and_passes_today_s_checks(
    second: ReasonRun, usage_run: AccuracyRun
) -> None:
    assert second.usage_from == THIRD_RUN_PATH.name
    assert second.usage_prompts_sha256 == usage_run.prompts_sha256
    assert out_of_date(second, usage_run) == []
    findings = _golden(usage_run)
    for arm in second.arms:
        for answer in arm.answers:
            if answer.rationale:
                assert check_reason(answer.rationale, findings[answer.key]) == [], answer.key


def test_the_scores_of_the_third_measurement_meet_the_rule_and_the_reading_does_not(
    second: ReasonRun,
    reasons: ExpectedReasons,
    usage_run: AccuracyRun,
    elsewhere: dict[FindingKey, frozenset[str]],
    readme: str,
) -> None:
    old = score_reasons(classifier_reasons(usage_run), reasons, elsewhere)
    new = score_reasons(step_reasons(second.arm_of("gpt-4o").answers), reasons, elsewhere)
    assert may_ship(new, old)
    mini = score_reasons(step_reasons(second.arm_of("gpt-4o-mini").answers), reasons, elsewhere)
    assert not may_ship(mini, old)
    for sentence in (
        "gpt-4o met every score, and failed the reading by hand that its rule also asked for.",
        "Read by hand, it fails part 3.",
        "So the rule was not met and nothing was switched on. No fourth measurement is made "
        "without asking.",
        "A denial still counts against the run.",
    ):
        assert sentence in readme, sentence


def test_what_the_reading_of_the_third_measurement_found_holds_for_the_stored_texts(
    second: ReasonRun, stored: ReasonRun, usage_run: AccuracyRun, readme: str
) -> None:
    """Four golden lines are function headers, and gpt-4o says each calls what it defines."""
    findings = _golden(usage_run)
    headers = sorted(
        key
        for key, finding in findings.items()
        if re.match(r"\s*function\s+\w+\s*\(", finding.sink_line)
    )
    assert headers == sorted(HEADERS)
    new = step_reasons(second.arm_of("gpt-4o").answers)
    before = step_reasons(stored.arm_of("gpt-4o").answers)
    says_calls = sorted(key for key, text in new.items() if "the line calls" in text)
    assert set(HEADERS) <= set(says_calls)
    for key in HEADERS:
        assert "the line defines" not in new[key] and "the line calls" in new[key], key
        assert "the line defines" in before[key] and "the line calls" not in before[key], key
    assert "In the function verifyNative, the line calls _tryVerifyNative" in new[HEADERS[1]]
    assert '"In the function verifyNative, the line calls _tryVerifyNative"' in readme
    assert 'The run before said "the line defines" for all four.' in readme
    # The two loose reasons the write-up quotes.
    assert "not malleable" in new[("ECDSA.sol", 148, "ecrecover")]
    assert "a cryptographic proof" in new[HEADERS[0]]
    # What the change was aimed at is gone: no denial, and every kind is named.
    assert not any(denies_an_account_check(text) for text in new.values())
    assert sum(denies_an_account_check(text) for text in before.values()) == 10
    assert "point addition on the BN254 curve" in new[("Groth16Verifier.sol", 6, "0x06")]
    assert "to perform a point addition on the BN254 curve" in readme


def test_the_three_runs_cost_what_the_write_up_says(
    second: ReasonRun, stored: ReasonRun, readme: str
) -> None:
    same_call = load_guidance_run(SAME_CALL_RUN_PATH)
    assert second.calls == 49 and second.cost_usd == pytest.approx(0.049822)
    assert same_call.calls + stored.calls + second.calls == 137
    assert round(same_call.cost_usd + stored.cost_usd + second.cost_usd, 4) == 0.1992
    assert "The three runs cost $0.1992 in 137 calls: $0.099612, $0.049750 and $0.049822." in readme
    assert second.cost_usd * 2 < DEFAULT_REASON_BUDGET_USD
