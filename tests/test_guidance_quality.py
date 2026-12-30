"""Scoring migration guidance against points written beforehand, with a fake model."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.classification_accuracy import THIRD_RUN_PATH, AccuracyRun, load_run, prompts_digest
from evals.guidance_quality import (
    DEFAULT_GUIDANCE_BUDGET_USD,
    FIRST_RUN_PATH,
    FOURTH_RUN_PATH,
    LIVE_FLAG,
    MAX_POINTS,
    MAX_RATIONALE_CHARS,
    POINTS_PATH,
    SAME_CALL_RUN_PATH,
    SECOND_RUN_PATH,
    SEVENTH_RUN_PATH,
    SIXTH_RUN_PATH,
    STORED_RUNS,
    THIRD_RUN_PATH_GUIDANCE,
    ExpectedPoints,
    GuidanceAnswer,
    GuidanceArm,
    GuidanceQualityError,
    GuidanceRun,
    GuidanceScore,
    LocatedGroup,
    Point,
    PointGroup,
    check_points_cover,
    classifier_guidance,
    format_scores,
    golden_findings,
    is_better,
    load_guidance_run,
    load_points,
    main,
    out_of_date,
    point_changes,
    points_by_finding,
    points_digest,
    render_run,
    run_guidance,
    score_texts,
    step_guidance,
)
from pydantic import ValidationError

from llm.classifier import Completion, ModelRouterConfig
from llm.guidance import (
    GUIDANCE_PROMPT_OPENING,
    MAX_GUIDANCE_CHARS,
    check_guidance,
    notes_shown,
)
from llm.metered import BudgetExceededError
from llm.reference_notes import load_reference_notes
from schemas.audit_schema import SignerSupport

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "evals" / "guidance" / "README.md"
DIGEST = "c" * 64
NEUTRAL = "Signers move to an account contract that is asked for its own check, on another scheme."
# The one golden finding the scanner reads a key check for. Its prompt holds what was read.
KEY_CHECK_FINDING = ("ERC20Permit.sol", 15, "ECDSA.")
# Shown the ERC-1271 note, which issue #234 corrected.
NOTE_FIX_FINDING = ("Safe.sol", 315, "isValidSignature")
# The golden findings that check no signer. Since issue #238 the scanner settles their
# difficulty by the kind of line and the guidance prompt states it.
NO_SIGNER_FINDINGS: list[tuple[str, int, str]] = [
    ("BLS12Verifier.sol", 6, "0x0b"),
    ("BLS12Verifier.sol", 7, "0x10"),
    ("Groth16Verifier.sol", 6, "0x06"),
    ("Groth16Verifier.sol", 7, "0x07"),
    ("Groth16Verifier.sol", 8, "0x08"),
    ("Modexp.sol", 6, "0x05"),
    ("P256.sol", 61, "P256.verify"),
    ("P256.sol", 63, "verifySolidity"),
    ("P256.sol", 72, "verifyNative"),
    ("P256.sol", 95, "0x100"),
    ("P256.sol", 102, "verifySolidity"),
    ("P256.sol", 126, "P256.recovery"),
    ("RSA.sol", 20, "RSA."),
]
# Shown the P-256 note, which issue #242 had name the schemes to move to.
P256_FINDINGS = [key for key in NO_SIGNER_FINDINGS if key[0] == "P256.sol"]


class FakeTransport:
    """Answer every guidance prompt with one text and record what was sent."""

    def __init__(self, text: str = NEUTRAL, *, prompt_tokens: int = 1_000) -> None:
        self.text = text
        self.prompt_tokens = prompt_tokens
        self.calls: list[tuple[str, str]] = []

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        self.calls.append((model, prompt))
        return Completion(
            text=json.dumps({"migration_guidance": self.text}),
            prompt_tokens=self.prompt_tokens,
            completion_tokens=100,
        )


@pytest.fixture(scope="module")
def points() -> ExpectedPoints:
    return load_points()


@pytest.fixture(scope="module")
def usage_run() -> AccuracyRun:
    return load_run(THIRD_RUN_PATH)


@pytest.fixture(scope="module")
def readme() -> str:
    return " ".join(README.read_text(encoding="utf-8").split())


# --- Points ------------------------------------------------------------------------------


def _point(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {"says": "It names ERC-1271.", "pattern": r"ERC-?1271"}
    payload.update(overrides)
    return payload


def _group(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "name": "KEY_ONLY",
        "about": "Only a key holder can sign.",
        "points": [_point()],
        "must_not": [_point(says="It says no change.", pattern="no change")],
    }
    payload.update(overrides)
    return payload


def _located(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file": "Demo.sol",
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "group": "KEY_ONLY",
    }
    payload.update(overrides)
    return payload


def _points(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "written_on": "2026-12-23",
        "written_before_any_guidance_call": True,
        "groups": [_group()],
        "findings": [_located()],
    }
    payload.update(overrides)
    return payload


def test_a_point_is_found_without_regard_to_case() -> None:
    point = Point.model_validate(_point())
    assert point.found_in("ask through erc1271") and point.found_in("ERC-1271")
    assert not point.found_in("ERC-2612") and not point.found_in("")
    assert point.added_after_first_run is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"says": ""},
        {"says": "s" * 201},
        {"says": None},
        {"pattern": ""},
        {"pattern": "p" * 601},
        {"pattern": "(unclosed"},
        {"pattern": "[a-"},
        {"pattern": None},
        {"added_after_first_run": "later"},
        {"weight": 2},
    ],
)
def test_a_bad_point_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Point.model_validate(_point(**overrides))


def test_a_group_gives_its_checks_with_or_without_the_later_ones() -> None:
    later = _point(says="Later check.", pattern="later", added_after_first_run=True)
    group = PointGroup.model_validate(_group(must_not=[_point(), later]))
    assert len(group.checks(as_first_written=False)) == 2
    assert [point.says for point in group.checks(as_first_written=True)] == ["It names ERC-1271."]
    assert PointGroup.model_validate(_group(must_not=[])).checks(as_first_written=False) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": ""},
        {"name": "key_only"},
        {"name": "1KEY"},
        {"name": "K" * 41},
        {"about": ""},
        {"about": "a" * 201},
        {"points": []},
        {"points": [_point()] * (MAX_POINTS + 1)},
        {"must_not": [_point()] * (MAX_POINTS + 1)},
        # A point good guidance must make is never added after a run was read.
        {"points": [_point(added_after_first_run=True)]},
        {"points": None},
        {"extra": 1},
    ],
)
def test_a_bad_group_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        PointGroup.model_validate(_group(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"file": ""},
        {"file": "../Demo.sol"},
        {"file": "/abs/Demo.sol"},
        {"line_number": 0},
        {"line_number": -1},
        {"line_number": None},
        {"matched_pattern": ""},
        {"group": ""},
        {"group": "G" * 41},
        {"extra": 1},
    ],
)
def test_a_bad_located_group_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        LocatedGroup.model_validate(_located(**overrides))


def test_points_round_trip_through_json_and_give_each_finding_its_group() -> None:
    points = ExpectedPoints.model_validate(_points())
    assert ExpectedPoints.model_validate_json(points.model_dump_json()) == points
    assert points.group_of()[("Demo.sol", 5, "ecrecover")].name == "KEY_ONLY"


@pytest.mark.parametrize(
    "overrides",
    [
        {"written_on": "23 December 2026"},
        {"written_on": "2026-13-01"},
        {"written_on": None},
        {"written_before_any_guidance_call": "maybe"},
        {"written_before_any_guidance_call": None},
        {"groups": []},
        {"groups": [_group(), _group()]},
        {"findings": []},
        {"findings": [_located(), _located()]},
        {"findings": [_located(group="OTHER")]},
        {"extra": 1},
    ],
)
def test_bad_points_are_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ExpectedPoints.model_validate(_points(**overrides))


@pytest.mark.parametrize(
    "missing", ["written_on", "written_before_any_guidance_call", "groups", "findings"]
)
def test_points_need_every_field(missing: str) -> None:
    payload = _points()
    del payload[missing]
    with pytest.raises(ValidationError):
        ExpectedPoints.model_validate(payload)


def test_load_points_reports_a_missing_or_bad_file(tmp_path: Path) -> None:
    with pytest.raises(GuidanceQualityError, match="invalid expected points"):
        load_points(tmp_path / "none.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(GuidanceQualityError, match="invalid expected points"):
        load_points(bad)


def test_points_must_cover_exactly_the_findings() -> None:
    points = ExpectedPoints.model_validate(_points())
    key = ("Demo.sol", 5, "ecrecover")
    check_points_cover(points, [key])
    for keys in (
        [],
        [key, ("Other.sol", 1, "ecrecover")],
        [("Other.sol", 1, "ecrecover")],
        [key, key],
    ):
        with pytest.raises(GuidanceQualityError, match="do not cover the findings"):
            check_points_cover(points, keys)


def test_the_committed_points_cover_the_golden_findings(
    points: ExpectedPoints, usage_run: AccuracyRun
) -> None:
    check_points_cover(points, usage_run.keys())
    assert points.written_on == "2026-12-23"
    assert points.written_before_any_guidance_call is True
    assert len(points.groups) == 8 and len(points.findings) == 20
    assert sum(len(group.points) for group in points.group_of().values()) == 46


def test_the_committed_points_mark_the_five_checks_added_after_the_first_run(
    points: ExpectedPoints,
) -> None:
    later = {
        group.name
        for group in points.groups
        for point in group.must_not
        if point.added_after_first_run
    }
    assert later == {
        "CONTRACT_SIGNER_ACCEPTED",
        "PAIRING_PROOF",
        "PAIRING_UNKNOWN_USE",
        "P256",
        "RSA",
    }
    assert (
        sum(point.added_after_first_run for group in points.groups for point in group.must_not) == 5
    )
    first_written = sum(
        bool(group.checks(as_first_written=True)) for group in points.group_of().values()
    )
    with_later = sum(
        bool(group.checks(as_first_written=False)) for group in points.group_of().values()
    )
    assert (first_written, with_later) == (10, 19)


def test_points_digest_is_of_the_file_s_bytes(tmp_path: Path) -> None:
    import hashlib

    assert points_digest() == hashlib.sha256(POINTS_PATH.read_bytes()).hexdigest()
    other = tmp_path / "points.json"
    other.write_bytes(POINTS_PATH.read_bytes() + b" ")
    assert points_digest(other) != points_digest()


# --- Scoring -----------------------------------------------------------------------------


def _two_findings() -> ExpectedPoints:
    return ExpectedPoints.model_validate(
        _points(
            groups=[
                _group(
                    points=[_point(), _point(says="It names a contract.", pattern="contract")],
                    must_not=[
                        _point(says="It says no change.", pattern="no change"),
                        _point(says="Later.", pattern="rewrite", added_after_first_run=True),
                    ],
                ),
                _group(name="FREE", must_not=[]),
            ],
            findings=[_located(), _located(file="Other.sol", group="FREE")],
        )
    )


def test_scoring_counts_points_full_marks_and_contradictions() -> None:
    points = _two_findings()
    first, second = ("Demo.sol", 5, "ecrecover"), ("Other.sol", 5, "ecrecover")
    score = score_texts({first: "Ask a contract through ERC-1271.", second: "Nothing."}, points)
    assert score == GuidanceScore(
        findings=2,
        written=2,
        points=3,
        points_made=2,
        every_point_made=1,
        checked_for_contradiction=1,
        contradictions=0,
    )
    against = score_texts(
        {first: "ERC-1271, so no change. Or rewrite it.", second: "ERC-1271"}, points
    )
    assert (against.points_made, against.every_point_made, against.contradictions) == (2, 1, 1)


def test_a_finding_with_no_text_makes_no_point_and_no_contradiction() -> None:
    points = _two_findings()
    score = score_texts({("Demo.sol", 5, "ecrecover"): ""}, points)
    assert (score.written, score.points_made, score.contradictions) == (0, 0, 0)
    assert score_texts({}, points).points == 3


def test_scoring_as_first_written_leaves_out_the_later_checks() -> None:
    points = _two_findings()
    texts = {("Demo.sol", 5, "ecrecover"): "Rewrite it to use ERC-1271."}
    assert score_texts(texts, points).contradictions == 1
    assert score_texts(texts, points, as_first_written=True).contradictions == 0


def test_scoring_refuses_a_text_for_a_finding_with_no_points() -> None:
    with pytest.raises(GuidanceQualityError, match="has no points"):
        score_texts({("Nowhere.sol", 1, "ecrecover"): "text"}, _two_findings())


def test_points_by_finding_counts_each_text_and_agrees_with_the_score() -> None:
    points = _two_findings()
    first, second = ("Demo.sol", 5, "ecrecover"), ("Other.sol", 5, "ecrecover")
    texts = {first: "Ask a contract through ERC-1271.", second: "Nothing."}
    counts = points_by_finding(texts, points)
    assert counts == {first: 2, second: 0}
    assert list(counts) == [first, second]
    assert sum(counts.values()) == score_texts(texts, points).points_made
    # A finding with no text, or an empty one, makes none and is still listed.
    assert points_by_finding({}, points) == {first: 0, second: 0}
    assert points_by_finding({first: ""}, points) == {first: 0, second: 0}


def test_points_by_finding_refuses_a_text_for_a_finding_with_no_points() -> None:
    with pytest.raises(GuidanceQualityError, match="has no points"):
        points_by_finding({("Nowhere.sol", 1, "ecrecover"): "text"}, _two_findings())
    with pytest.raises(GuidanceQualityError, match="has no points"):
        point_changes({}, {("Nowhere.sol", 1, "ecrecover"): "text"}, _two_findings())
    with pytest.raises(GuidanceQualityError, match="has no points"):
        point_changes({("Nowhere.sol", 1, "ecrecover"): "text"}, {}, _two_findings())


def test_point_changes_lists_only_the_findings_that_differ_old_count_first() -> None:
    points = _two_findings()
    first, second = ("Demo.sol", 5, "ecrecover"), ("Other.sol", 5, "ecrecover")
    old = {first: "Ask a contract through ERC-1271.", second: "ERC-1271"}
    assert point_changes(old, old, points) == {}
    new = {first: "Use ERC-1271.", second: "ERC-1271"}
    assert point_changes(new, old, points) == {first: (2, 1)}
    assert point_changes(old, new, points) == {first: (1, 2)}
    # A text that is gone loses every point it made.
    assert point_changes({first: "Ask a contract through ERC-1271."}, old, points) == {
        second: (1, 0)
    }


def test_the_sixth_run_has_a_name_of_its_own_beside_the_same_call_run() -> None:
    assert SIXTH_RUN_PATH.name == "sixth_run.json"
    assert SIXTH_RUN_PATH.parent == FOURTH_RUN_PATH.parent == SAME_CALL_RUN_PATH.parent
    assert SIXTH_RUN_PATH not in (FOURTH_RUN_PATH, SAME_CALL_RUN_PATH)


def test_the_seventh_run_has_a_name_of_its_own() -> None:
    assert SEVENTH_RUN_PATH.name == "seventh_run.json"
    assert SEVENTH_RUN_PATH.parent == SIXTH_RUN_PATH.parent
    assert SEVENTH_RUN_PATH not in (FOURTH_RUN_PATH, SAME_CALL_RUN_PATH, SIXTH_RUN_PATH)


def _score(**overrides: int) -> GuidanceScore:
    values = {
        "findings": 20,
        "written": 20,
        "points": 46,
        "points_made": 10,
        "every_point_made": 3,
        "checked_for_contradiction": 19,
        "contradictions": 0,
    }
    values.update(overrides)
    return GuidanceScore(**values)


def test_better_means_more_points_no_contradiction_and_nothing_lost() -> None:
    old = _score(contradictions=4)
    assert is_better(_score(points_made=11), old)
    assert not is_better(_score(points_made=10), old)
    assert not is_better(_score(points_made=40, contradictions=1), old)
    assert not is_better(_score(points_made=40, every_point_made=2), old)
    assert not is_better(_score(points_made=40, written=19), old)
    assert is_better(_score(points_made=11, every_point_made=3, written=20), old)


# --- A stored run ------------------------------------------------------------------------


def _answer(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file": "Demo.sol",
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "routed": True,
        "migration_guidance": NEUTRAL,
        "note_ids": ["note-ecrecover-general"],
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
        "failure": "GuidanceError: no acceptable guidance after 3 attempts",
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
        "arms": [
            _arm(model="gpt-4o-mini", answers=[_answer(routed=False)]),
            _arm(),
        ],
    }
    payload.update(overrides)
    return payload


def test_an_answer_and_a_failure_are_read() -> None:
    assert GuidanceAnswer.model_validate(_answer()).key == ("Demo.sol", 5, "ecrecover")
    failure = GuidanceAnswer.model_validate(_failure())
    assert (failure.migration_guidance, failure.note_ids, failure.prompt_sha256) == ("", [], "")


@pytest.mark.parametrize(
    "payload",
    [
        _answer(file="../Demo.sol"),
        _answer(line_number=0),
        _answer(matched_pattern=""),
        _answer(routed=None),
        _answer(migration_guidance="g" * (MAX_GUIDANCE_CHARS + 1)),
        _answer(migration_guidance="two\nlines"),
        _answer(migration_guidance="hidden\u202e"),
        _answer(prompt_sha256="c" * 63),
        _answer(prompt_sha256="C" * 64),
        _answer(note_ids=[f"note-{number}" for number in range(13)]),
        _answer(extra=1),
        # Guidance or a failure, and not both or neither.
        _answer(failure="It failed."),
        _answer(migration_guidance="", prompt_sha256=""),
        # Guidance carries the digest of its prompt, and a failure none.
        _answer(prompt_sha256=""),
        _failure(prompt_sha256=DIGEST),
        _failure(note_ids=["note-a"]),
        _failure(failure="f" * 201),
        _failure(failure="two\nlines"),
    ],
)
def test_a_bad_answer_is_refused(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        GuidanceAnswer.model_validate(payload)


def test_an_answer_needs_routed() -> None:
    payload = _answer()
    del payload["routed"]
    with pytest.raises(ValidationError):
        GuidanceAnswer.model_validate(payload)


@pytest.mark.parametrize(
    "overrides",
    [
        {"model": ""},
        {"model": "gpt 4o"},
        {"model": "<b>"},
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
        GuidanceArm.model_validate(_arm(**overrides))


def test_a_run_round_trips_through_its_stored_form(tmp_path: Path) -> None:
    run = GuidanceRun.model_validate(_run())
    path = tmp_path / "run.json"
    path.write_text(render_run(run), encoding="utf-8")
    assert load_guidance_run(path) == run
    assert run.calls == 2 and run.cost_usd == pytest.approx(0.006)
    assert [answer.routed for answer in run.routed()] == [True]


@pytest.mark.parametrize(
    "overrides",
    [
        {"run_on": "yesterday"},
        {"run_on": "2026-02-30"},
        {"usage_from": "../third_run.json"},
        {"usage_from": "third_run.txt"},
        {"usage_from": ""},
        {"usage_prompts_sha256": "c" * 63},
        {"usage_prompts_sha256": ""},
        {"arms": []},
        {"arms": [_arm(), _arm()]},
        {"arms": [_arm()] * 5},
        # Every arm answers the same findings in the same order.
        {
            "arms": [
                _arm(model="gpt-4o-mini", answers=[_answer(routed=False, line_number=6)]),
                _arm(),
            ]
        },
        # Each finding is routed to exactly one model.
        {"arms": [_arm(model="gpt-4o-mini"), _arm()]},
        {
            "arms": [
                _arm(model="gpt-4o-mini", answers=[_answer(routed=False)]),
                _arm(answers=[_answer(routed=False)]),
            ]
        },
        {"arms": [_arm(answers=[_answer(), _answer()])]},
        {"extra": 1},
    ],
)
def test_a_bad_run_is_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        GuidanceRun.model_validate(_run(**overrides))


@pytest.mark.parametrize("missing", ["run_on", "usage_from", "usage_prompts_sha256", "arms"])
def test_a_run_needs_every_field(missing: str) -> None:
    payload = _run()
    del payload[missing]
    with pytest.raises(ValidationError):
        GuidanceRun.model_validate(payload)


def test_load_run_reports_a_missing_or_bad_file(tmp_path: Path) -> None:
    with pytest.raises(GuidanceQualityError, match="invalid stored run none.json"):
        load_guidance_run(tmp_path / "none.json")
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(GuidanceQualityError, match="invalid stored run bad.json"):
        load_guidance_run(bad)


# --- The stored runs ---------------------------------------------------------------------

# model -> (points made, findings with every point, contradictions under all checks)
STORED_SCORES: dict[Path, dict[str, tuple[int, int, int]]] = {
    FIRST_RUN_PATH: {"gpt-4o-mini": (33, 12, 9), "gpt-4o": (38, 13, 6), "routed": (36, 14, 9)},
    SECOND_RUN_PATH: {"gpt-4o-mini": (43, 17, 3), "gpt-4o": (42, 16, 0), "routed": (41, 15, 0)},
    THIRD_RUN_PATH_GUIDANCE: {
        "gpt-4o-mini": (40, 15, 0),
        "gpt-4o": (41, 16, 0),
        "routed": (40, 15, 0),
    },
    FOURTH_RUN_PATH: {"gpt-4o-mini": (38, 13, 0), "gpt-4o": (41, 16, 0), "routed": (39, 14, 0)},
    SIXTH_RUN_PATH: {"gpt-4o-mini": (32, 9, 0), "gpt-4o": (42, 16, 0), "routed": (37, 11, 0)},
    SEVENTH_RUN_PATH: {"gpt-4o-mini": (39, 15, 0), "gpt-4o": (40, 14, 0), "routed": (40, 14, 0)},
}
STORED_COSTS = {
    FIRST_RUN_PATH: 0.0607,
    SECOND_RUN_PATH: 0.0656,
    THIRD_RUN_PATH_GUIDANCE: 0.0661,
    FOURTH_RUN_PATH: 0.0659,
    SIXTH_RUN_PATH: 0.0699,
    SEVENTH_RUN_PATH: 0.0695,
}
# The sixth run asked twice for one answer of each model, and the seventh for two answers
# of the smaller model. No other run asked twice.
STORED_CALLS = {
    FIRST_RUN_PATH: 40,
    SECOND_RUN_PATH: 40,
    THIRD_RUN_PATH_GUIDANCE: 40,
    FOURTH_RUN_PATH: 40,
    SIXTH_RUN_PATH: 42,
    SEVENTH_RUN_PATH: 42,
}
# The smaller model's calls and the larger's, where they are not half the run's each.
STORED_ARM_CALLS = {SEVENTH_RUN_PATH: [22, 20]}
STORED_DAYS = {
    FIRST_RUN_PATH: "2026-12-23",
    SECOND_RUN_PATH: "2026-12-23",
    THIRD_RUN_PATH_GUIDANCE: "2026-12-23",
    FOURTH_RUN_PATH: "2026-12-23",
    SIXTH_RUN_PATH: "2026-12-27",
    SEVENTH_RUN_PATH: "2026-12-30",
}


def test_there_are_six_stored_runs_and_the_last_is_the_one_loaded_by_default() -> None:
    assert STORED_RUNS == (
        FIRST_RUN_PATH,
        SECOND_RUN_PATH,
        THIRD_RUN_PATH_GUIDANCE,
        FOURTH_RUN_PATH,
        SIXTH_RUN_PATH,
        SEVENTH_RUN_PATH,
    )
    assert set(STORED_SCORES) == set(STORED_COSTS) == set(STORED_CALLS) == set(STORED_RUNS)
    assert set(STORED_DAYS) == set(STORED_RUNS)
    assert load_guidance_run() == load_guidance_run(SEVENTH_RUN_PATH)
    assert load_guidance_run() != load_guidance_run(SIXTH_RUN_PATH)
    assert load_guidance_run() != load_guidance_run(FOURTH_RUN_PATH)


@pytest.mark.parametrize("path", STORED_RUNS, ids=lambda path: path.name)
def test_a_stored_run_scores_what_the_write_up_says(
    path: Path, points: ExpectedPoints, readme: str
) -> None:
    run = load_guidance_run(path)
    texts = {arm.model: step_guidance(arm.answers) for arm in run.arms}
    texts["routed"] = step_guidance(run.routed())
    for name, (made, every, contradictions) in STORED_SCORES[path].items():
        score = score_texts(texts[name], points)
        assert (score.points_made, score.every_point_made, score.contradictions) == (
            made,
            every,
            contradictions,
        ), name
        assert score.written == score.findings == 20
        assert score.points == 46 and score.checked_for_contradiction == 19
        # Under the checks as first written, no run of the step contradicts anything.
        assert score_texts(texts[name], points, as_first_written=True).contradictions == 0
    assert run.calls == STORED_CALLS[path]
    halves = [STORED_CALLS[path] // 2] * 2
    assert [arm.calls for arm in run.arms] == STORED_ARM_CALLS.get(path, halves)
    assert round(run.cost_usd, 4) == STORED_COSTS[path]
    assert f"${STORED_COSTS[path]:.4f}" in readme
    mini, large = STORED_SCORES[path]["gpt-4o-mini"], STORED_SCORES[path]["gpt-4o"]
    assert f"| {mini[0]} of 46 | {mini[1]} of 20 | {mini[2]} of 19 |" in readme
    assert f"| {large[0]} of 46 | {large[1]} of 20 | {large[2]} of 19 |" in readme


def test_the_classification_call_s_guidance_scores_what_the_write_up_says(
    points: ExpectedPoints, usage_run: AccuracyRun, readme: str
) -> None:
    score = score_texts(classifier_guidance(usage_run), points)
    assert (score.points_made, score.every_point_made, score.contradictions) == (2, 0, 4)
    assert (
        score_texts(classifier_guidance(usage_run), points, as_first_written=True).contradictions
        == 4
    )
    assert "| 2 of 46 | 0 of 20 | 4 of 19 |" in readme


def test_the_run_that_ships_is_better_and_the_first_is_not(
    points: ExpectedPoints, usage_run: AccuracyRun
) -> None:
    old = score_texts(classifier_guidance(usage_run), points)

    def better(path: Path, model: str) -> bool:
        arm = next(arm for arm in load_guidance_run(path).arms if arm.model == model)
        return is_better(score_texts(step_guidance(arm.answers), points), old)

    assert better(SIXTH_RUN_PATH, "gpt-4o") and better(SIXTH_RUN_PATH, "gpt-4o-mini")
    assert better(FOURTH_RUN_PATH, "gpt-4o") and better(FOURTH_RUN_PATH, "gpt-4o-mini")
    assert better(THIRD_RUN_PATH_GUIDANCE, "gpt-4o")
    assert not better(FIRST_RUN_PATH, "gpt-4o") and not better(FIRST_RUN_PATH, "gpt-4o-mini")
    assert not better(SECOND_RUN_PATH, "gpt-4o-mini")


def test_every_stored_run_used_the_labels_of_the_stored_classification_run(
    usage_run: AccuracyRun,
) -> None:
    for path in STORED_RUNS:
        run = load_guidance_run(path)
        assert run.run_on == STORED_DAYS[path]
        assert run.usage_from == THIRD_RUN_PATH.name
        assert run.usage_prompts_sha256 == usage_run.prompts_sha256
        assert [answer.key for answer in run.arms[0].answers] == usage_run.keys()
        assert not any(answer.failure for arm in run.arms for answer in arm.answers)


def test_the_classification_prompts_are_the_ones_the_stored_runs_were_made_with(
    usage_run: AccuracyRun,
) -> None:
    """The guidance step is a call of its own: the classification prompts did not change."""
    assert prompts_digest() == usage_run.prompts_sha256


def test_the_last_stored_run_was_written_from_today_s_prompts_and_passes_today_s_checks(
    usage_run: AccuracyRun,
) -> None:
    """Fails when a note or the prompt changes without a new measured run.

    The fourth run was held to this until issues #228, #234 and #238 changed the prompt
    for 15 of the 20 findings, each measured on the published findings it touched. The
    sixth run was made after them (issue #240). Issues #242 and #244 then changed the
    P-256 note that six findings are shown, each measured by ``evals/key_check_guidance.py``
    on the published P-256 findings. The seventh run was made after them (issue #246), and
    it is held to this with none excepted.
    """
    assert sorted(out_of_date(load_guidance_run(SIXTH_RUN_PATH), usage_run)) == sorted(
        P256_FINDINGS
    )
    assert len(P256_FINDINGS) == 6
    run = load_guidance_run(SEVENTH_RUN_PATH)
    assert run == load_guidance_run()
    assert out_of_date(run, usage_run) == []
    assert not any(answer.failure for arm in run.arms for answer in arm.answers)
    assert all(answer.prompt_sha256 for arm in run.arms for answer in arm.answers)
    no_signer = {
        (finding.file_path.rsplit("/", 1)[-1], finding.line_number, finding.matched_pattern)
        for _, finding in golden_findings(usage_run)
        if finding is not None and finding.signer_support is SignerSupport.NOT_APPLICABLE
    }
    assert no_signer == set(NO_SIGNER_FINDINGS)
    findings = {
        (
            finding.file_path.rsplit("/", 1)[-1],
            finding.line_number,
            finding.matched_pattern,
        ): finding
        for _, finding in golden_findings(usage_run)
        if finding is not None
    }
    large = next(arm for arm in run.arms if arm.model == "gpt-4o")
    for answer in large.answers:
        finding = findings[answer.key]
        notes = notes_shown(finding)
        assert [note.note_id for note in notes] == answer.note_ids
        assert check_guidance(answer.migration_guidance, finding, notes) == [], answer.key


def test_an_earlier_stored_run_is_out_of_date_and_kept_as_a_record(usage_run: AccuracyRun) -> None:
    """The fourth run is from another prompt for 15 findings.

    One since issue #228: the scanner reads how its signature reaches the function. One
    since issue #234: the ERC-1271 note it is shown gives the earlier form of the call
    too. Thirteen since issue #238: they check no signer, and the prompt states the
    difficulty the scanner settles by the kind of line.
    """
    assert len(out_of_date(load_guidance_run(FIRST_RUN_PATH), usage_run)) == 20
    fourth = out_of_date(load_guidance_run(FOURTH_RUN_PATH), usage_run)
    assert sorted(fourth) == sorted([*NO_SIGNER_FINDINGS, KEY_CHECK_FINDING, NOTE_FIX_FINDING])
    assert len(NO_SIGNER_FINDINGS) == 13 and len(fourth) == 15
    third = out_of_date(load_guidance_run(THIRD_RUN_PATH_GUIDANCE), usage_run)
    assert sorted(third) == sorted(
        [("ECDSA.sol", 148, "ecrecover"), *NO_SIGNER_FINDINGS, KEY_CHECK_FINDING, NOTE_FIX_FINDING]
    )


def test_format_scores_names_every_arm_and_the_verdict(
    points: ExpectedPoints, usage_run: AccuracyRun
) -> None:
    text = format_scores(load_guidance_run(FOURTH_RUN_PATH), usage_run, points)
    lines = text.splitlines()
    assert lines[0] == "run of 2026-12-23: 40 calls, $0.0659"
    assert lines[1].startswith(
        "  the classification call (full mode, as routed): 2 of 46 points made;"
    )
    assert "(4 of 10 under the checks as first written)" in lines[1]
    assert lines[3].startswith(
        "  the guidance step, gpt-4o: 41 of 46 points made; every point made for 16 of 20"
    )
    assert lines[-1] == "  gpt-4o: the guidance step is better than the classification call"
    first = format_scores(load_guidance_run(FIRST_RUN_PATH), usage_run, points)
    assert first.splitlines()[-1].endswith("is not better than the classification call")


# --- Running -----------------------------------------------------------------------------


def test_golden_findings_carry_the_stored_usage_labels_and_the_scanner_s_answer(
    usage_run: AccuracyRun,
) -> None:
    paired = golden_findings(usage_run)
    assert len(paired) == 20
    for sink, finding in paired:
        assert finding is not None
        assert finding.context_window == sink["context_window"]
        assert finding.signer_support.value == sink["signer_support"]


def test_golden_findings_refuse_a_run_that_answers_other_findings(
    usage_run: AccuracyRun, tmp_path: Path
) -> None:
    (tmp_path / "expected_sinks.json").write_text("[]", encoding="utf-8")
    with pytest.raises((GuidanceQualityError, Exception)):
        golden_findings(usage_run, tmp_path)


def test_a_run_asks_each_model_once_for_each_finding(usage_run: AccuracyRun) -> None:
    transport = FakeTransport()
    run = run_guidance(transport, usage_run, today="2027-01-02")
    assert run.run_on == "2027-01-02" and run.usage_from == "third_run.json"
    assert [arm.model for arm in run.arms] == ["gpt-4o-mini", "gpt-4o"]
    assert [arm.calls for arm in run.arms] == [20, 20]
    assert len(transport.calls) == 40
    assert all(prompt.startswith(GUIDANCE_PROMPT_OPENING) for _, prompt in transport.calls)
    assert all(str(Path.home()) not in prompt for _, prompt in transport.calls)
    assert all(answer.migration_guidance == NEUTRAL for arm in run.arms for answer in arm.answers)
    assert run.arms[1].cost_usd > run.arms[0].cost_usd > 0
    assert len(run.routed()) == 20
    assert out_of_date(run, usage_run) == []
    assert GuidanceRun.model_validate_json(render_run(run)) == run


def test_a_run_records_a_finding_no_guidance_was_accepted_for(usage_run: AccuracyRun) -> None:
    transport = FakeTransport("The scanner says that nothing has to be done about this line.")
    run = run_guidance(transport, usage_run, budget_usd=2.0)
    assert len(transport.calls) == 2 * 20 * 3
    for arm in run.arms:
        assert arm.calls == 60
        for answer in arm.answers:
            assert answer.migration_guidance == "" and answer.prompt_sha256 == ""
            assert answer.failure.startswith("GuidanceError: no acceptable guidance after 3")


def test_a_run_that_reaches_the_budget_returns_nothing(usage_run: AccuracyRun) -> None:
    with pytest.raises(BudgetExceededError):
        run_guidance(FakeTransport(prompt_tokens=4_000), usage_run, budget_usd=0.01)


def test_a_run_needs_two_models_with_prices(usage_run: AccuracyRun) -> None:
    transport = FakeTransport()
    same = ModelRouterConfig(fast_model="gpt-4o", reasoning_model="gpt-4o")
    with pytest.raises(GuidanceQualityError, match="two different models"):
        run_guidance(transport, usage_run, router=same)
    unpriced = ModelRouterConfig(fast_model="gpt-4o-mini", reasoning_model="unpriced-model")
    with pytest.raises(Exception, match="unpriced-model"):
        run_guidance(transport, usage_run, router=unpriced)
    assert transport.calls == []


@pytest.mark.parametrize("budget", [0.0, -1.0, 5.01, float("nan")])
def test_a_run_refuses_a_budget_that_is_not_allowed(usage_run: AccuracyRun, budget: float) -> None:
    transport = FakeTransport()
    with pytest.raises(ValueError):
        run_guidance(transport, usage_run, budget_usd=budget)
    assert transport.calls == []


# --- The command -------------------------------------------------------------------------


def test_command_prints_every_stored_run_and_makes_no_call(
    capsys: pytest.CaptureFixture[str],
) -> None:
    transport = FakeTransport()
    assert main([], env={LIVE_FLAG: "1"}, transport=transport) == 0
    out = capsys.readouterr().out
    for path in (*STORED_RUNS, SAME_CALL_RUN_PATH):
        assert path.name in out
    assert out.index(FOURTH_RUN_PATH.name) < out.index(SIXTH_RUN_PATH.name)
    assert out.index(SIXTH_RUN_PATH.name) < out.index(SEVENTH_RUN_PATH.name)
    assert out.index(SEVENTH_RUN_PATH.name) < out.index(SAME_CALL_RUN_PATH.name)
    assert "run of 2026-12-27: 42 calls, $0.0699" in out
    assert "run of 2026-12-30: 42 calls, $0.0695" in out
    assert out.count("the classification call (full mode, as routed): 2 of 46 points made") == 7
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
    assert load_guidance_run(output).calls == 40
    assert str(Path.home()) not in output.read_text(encoding="utf-8")


def test_command_writes_nothing_when_the_budget_is_reached(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "run.json"
    code = main(
        ["--live", "--output", str(output), "--budget-usd", "0.01"],
        env={LIVE_FLAG: "1"},
        transport=FakeTransport(prompt_tokens=4_000),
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


def test_the_default_budget_covers_a_run_with_room(readme: str) -> None:
    assert DEFAULT_GUIDANCE_BUDGET_USD == 0.30
    assert max(STORED_COSTS.values()) * 4 < DEFAULT_GUIDANCE_BUDGET_USD


# --- The write-up ------------------------------------------------------------------------


def test_the_write_up_says_what_the_measure_cannot_show(readme: str) -> None:
    for sentence in (
        "It cannot tell a true sentence from a false one that uses the same words.",
        "Five of the checks for contradiction were added after the first run was read.",
        "The first run passed the measure as first written and was not shipped.",
        "One author wrote the points, the notes and the prompt.",
    ):
        assert sentence in readme, sentence


def test_the_write_up_gives_the_cost_of_everything_the_work_spent(readme: str) -> None:
    total = sum(STORED_COSTS.values())
    assert round(total, 4) == 0.3977 and sum(STORED_CALLS.values()) == 244
    assert (
        "The six runs cost $0.3977 in 244 calls: $0.0607, $0.0656, $0.0661, $0.0659, $0.0699 and "
        "$0.0695."
    ) in readme
    assert "$0.4779 in 138 calls" in readme
    assert "12 ($0.0471) after four notes were corrected" in readme
    assert "4 ($0.0157) to give two texts the check the scanner rewrote" in " ".join(readme.split())
    assert "22 ($0.0669) after the scanner" in " ".join(readme.split())
    assert (
        "13 ($0.0489) after the P-256 note was given the schemes to move to, and 10 ($0.0376) "
        "after that note was reworded"
    ) in " ".join(readme.split())
    assert round(0.3246 + 0.0669, 4) == 0.3915 and 93 + 22 == 115
    # The sum is of the unrounded amounts: $0.391482, $0.048857 and $0.037597.
    assert round(0.391482 + 0.048857, 4) == 0.4403 and 115 + 13 == 128
    assert round(0.391482 + 0.048857 + 0.037597, 4) == 0.4779 and 128 + 10 == 138
    assert round(0.3977 + 0.4779, 4) == 0.8756
    assert "Together, $0.8756." in readme


# --- Added after seeded faults -------------------------------------------------------------


def test_a_run_refuses_one_model_twice_even_when_the_routing_fits() -> None:
    twice = _run(arms=[_arm(answers=[_answer(routed=False)]), _arm()])
    with pytest.raises(ValidationError, match="a model is run twice"):
        GuidanceRun.model_validate(twice)


def test_a_run_refuses_arms_that_answer_in_another_order() -> None:
    first, second = _answer(), _answer(line_number=6, routed=False)
    swapped = [_answer(line_number=6), _answer(routed=False)]
    with pytest.raises(ValidationError, match="same findings in the same order"):
        GuidanceRun.model_validate(
            _run(
                arms=[
                    _arm(model="gpt-4o-mini", answers=[first, second]),
                    _arm(answers=swapped),
                ]
            )
        )
    in_order = [_answer(routed=False), _answer(line_number=6)]
    assert GuidanceRun.model_validate(
        _run(arms=[_arm(model="gpt-4o-mini", answers=[first, second]), _arm(answers=in_order)])
    )


def test_a_finding_with_no_text_makes_no_point_even_for_a_pattern_that_matches_nothing() -> None:
    points = ExpectedPoints.model_validate(
        _points(groups=[_group(points=[_point(pattern="x*")], must_not=[])])
    )
    key = ("Demo.sol", 5, "ecrecover")
    assert score_texts({key: ""}, points).points_made == 0
    assert score_texts({}, points).points_made == 0
    assert score_texts({key: "anything"}, points).points_made == 1


def test_a_run_sends_every_prompt_through_the_path_guard(
    usage_run: AccuracyRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    from evals import guidance_quality

    from llm.corpus_classifier import LocalPathError, PathGuardTransport

    def guard(sender: object) -> PathGuardTransport:
        return PathGuardTransport(sender, forbidden=(GUIDANCE_PROMPT_OPENING,))  # type: ignore[arg-type]

    monkeypatch.setattr(guidance_quality, "PathGuardTransport", guard)
    transport = FakeTransport()
    with pytest.raises(LocalPathError):
        run_guidance(transport, usage_run)
    assert transport.calls == []


# --- The run that asked for the reason too -----------------------------------------------

REASON = "In the function check, the line calls ecrecover to find who signed."


def _with_reasons(**overrides: object) -> dict[str, object]:
    payload = _run(
        reasons_sha256=DIGEST,
        arms=[
            _arm(model="gpt-4o-mini", answers=[_answer(routed=False, rationale=REASON)]),
            _arm(answers=[_answer(rationale=REASON)]),
        ],
    )
    payload.update(overrides)
    return payload


def test_an_answer_may_carry_the_reason_written_in_the_same_call() -> None:
    assert GuidanceAnswer.model_validate(_answer()).rationale == ""
    assert GuidanceAnswer.model_validate(_answer(rationale=REASON)).rationale == REASON
    assert GuidanceAnswer.model_validate(_answer(rationale="r" * MAX_RATIONALE_CHARS))
    assert MAX_RATIONALE_CHARS == 400


@pytest.mark.parametrize(
    "payload",
    [
        _answer(rationale="r" * (MAX_RATIONALE_CHARS + 1)),
        _answer(rationale="two\nlines"),
        _answer(rationale="hidden\u202e"),
        _answer(rationale=" padded"),
        _answer(rationale=None),
        _failure(rationale=REASON),
    ],
)
def test_a_bad_reason_in_an_answer_is_refused(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        GuidanceAnswer.model_validate(payload)


def test_a_run_with_reasons_round_trips_and_says_it_has_them() -> None:
    run = GuidanceRun.model_validate(_with_reasons())
    assert GuidanceRun.model_validate_json(render_run(run)) == run
    assert run.reasons_sha256 == DIGEST
    assert GuidanceRun.model_validate(_run()).reasons_sha256 == ""


@pytest.mark.parametrize(
    "overrides",
    [
        # Reasons with no digest of what they are scored by, and a digest with no reasons.
        {"reasons_sha256": ""},
        {"reasons_sha256": "C" * 64},
        {"reasons_sha256": "c" * 63},
        {
            "arms": [
                _arm(model="gpt-4o-mini", answers=[_answer(routed=False)]),
                _arm(answers=[_answer(rationale=REASON)]),
            ]
        },
        {"arms": _run()["arms"]},
    ],
)
def test_a_run_carries_reasons_for_all_its_guidance_with_their_digest_or_none(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        GuidanceRun.model_validate(_with_reasons(**overrides))


def test_a_failure_beside_guidance_with_reasons_is_allowed() -> None:
    run = GuidanceRun.model_validate(
        _with_reasons(
            arms=[
                _arm(model="gpt-4o-mini", answers=[_failure(routed=False)]),
                _arm(answers=[_answer(rationale=REASON)]),
            ]
        )
    )
    assert run.arms[0].answers[0].failure


# (points made, every point made, contradictions, written)
SAME_CALL_SCORES = {
    "gpt-4o-mini": (41, 16, 0, 20),
    "gpt-4o": (36, 12, 0, 18),
    "routed": (39, 15, 0, 19),
}


def test_the_same_call_run_is_kept_as_a_record_and_is_not_the_run_that_ships(
    points: ExpectedPoints, usage_run: AccuracyRun, readme: str
) -> None:
    assert SAME_CALL_RUN_PATH.name == "fifth_run.json"
    assert SAME_CALL_RUN_PATH not in STORED_RUNS
    run = load_guidance_run(SAME_CALL_RUN_PATH)
    assert run != load_guidance_run()
    texts = {arm.model: step_guidance(arm.answers) for arm in run.arms}
    texts["routed"] = step_guidance(run.routed())
    for name, (made, every, contradictions, written) in SAME_CALL_SCORES.items():
        score = score_texts(texts[name], points)
        assert (
            score.points_made,
            score.every_point_made,
            score.contradictions,
            score.written,
        ) == (made, every, contradictions, written), name
    assert (run.calls, round(run.cost_usd, 4)) == (47, 0.0996)
    failed = [answer.key for arm in run.arms for answer in arm.answers if answer.failure]
    assert failed == [("Modexp.sol", 6, "0x05"), ("P256.sol", 126, "P256.recovery")]
    assert all(
        answer.rationale for arm in run.arms for answer in arm.answers if answer.migration_guidance
    )
    # Its prompt asked for two keys and is not today's, so all of it is out of date.
    assert len(out_of_date(run, usage_run)) == 20
    assert "Its guidance made 36 of 46 points and every point for 12 findings." in readme
    assert "the guidance prompt was put back byte for byte" in readme


# --- The sixth run: the measure made again from today's prompts (issue #240) ---------------

HANDS_BACK = "Determine a suitable quantum-resistant scheme"


def _arm_texts(path: Path, model: str) -> dict[tuple[str, int, str], str]:
    arm = next(arm for arm in load_guidance_run(path).arms if arm.model == model)
    return step_guidance(arm.answers)


def test_the_sixth_run_s_table_gives_both_runs_by_day(readme: str) -> None:
    assert "## Run 6: the measure made again from today's prompts" in readme
    for row in (
        "| Run 4, gpt-4o, 23 December | 41 of 46 | 16 of 20 | 0 of 19 |",
        "| Run 6, gpt-4o, 27 December | 42 of 46 | 16 of 20 | 0 of 19 |",
        "| Run 4, gpt-4o-mini, 23 December | 38 of 46 | 13 of 20 | 0 of 19 |",
        "| Run 6, gpt-4o-mini, 27 December | 32 of 46 | 9 of 20 | 0 of 19 |",
        "| Run 6, gpt-4o-mini | 32 of 46 | 9 of 20 | 0 of 19 |",
        "| Run 6, gpt-4o | 42 of 46 | 16 of 20 | 0 of 19 |",
    ):
        assert row in readme, row
    assert "It was fixed beforehand that the run is made once and reported whatever it scores." in (
        readme
    )
    assert "It does not show that the guidance got better." in readme
    assert "There is no run 5 in the table" in readme


def test_the_sixth_run_changed_the_count_of_three_findings_for_the_model_that_ships(
    points: ExpectedPoints, readme: str
) -> None:
    new, old = _arm_texts(SIXTH_RUN_PATH, "gpt-4o"), _arm_texts(FOURTH_RUN_PATH, "gpt-4o")
    assert point_changes(new, old, points) == {
        ("BLS12Verifier.sol", 6, "0x0b"): (0, 1),
        ("Safe.sol", 329, "ecrecover"): (3, 2),
        ("SignatureChecker.sol", 20, "SignatureChecker."): (2, 3),
    }
    assert (
        "`BLS12Verifier.sol:6` went from 0 of 2 to 1 and `SignatureChecker.sol:20` from 2 of 3 "
        "to 3, and `Safe.sol:329` went from 3 of 3 to 2."
    ) in readme
    groups = points.group_of()
    missed = [
        (key, point.says)
        for key, group in groups.items()
        for point in group.points
        if not point.found_in(new[key])
    ]
    assert missed == [
        (("BLS12Verifier.sol", 6, "0x0b"), "It names the two cases: a proof and a signature."),
        (("BLS12Verifier.sol", 7, "0x10"), "It names the two cases: a proof and a signature."),
        (("Safe.sol", 325, "ecrecover"), "It names the way a contract signs: ERC-1271."),
        (("Safe.sol", 329, "ecrecover"), "It names the way a contract signs: ERC-1271."),
    ]
    assert "The four points missed are two points twice" in readme


def test_the_sixth_run_s_smaller_model_lost_six_points_on_six_findings(
    points: ExpectedPoints, readme: str
) -> None:
    new = _arm_texts(SIXTH_RUN_PATH, "gpt-4o-mini")
    old = _arm_texts(FOURTH_RUN_PATH, "gpt-4o-mini")
    changes = point_changes(new, old, points)
    assert len(changes) == 6
    assert all(after == before - 1 for before, after in changes.values())
    assert sorted(key[0] for key in changes) == ["BLS12Verifier.sol"] * 2 + ["P256.sol"] * 4
    assert "Six points fewer than run 4, on six findings" in readme
    lost = [key for key in changes if key[0] == "P256.sol"]
    assert sorted(key[1] for key in lost) == [61, 63, 72, 95]
    assert all("account" in old[key] and "account" not in new[key] for key in lost)
    assert all("ontract that calls" in new[key] or "calling contract" in new[key] for key in lost)
    quoted = "must be updated to use a different signature verification scheme"
    updated = [key[1] for key in P256_FINDINGS if quoted in new[key]]
    assert updated == [72, 95] and quoted in readme
    # Two texts say the opposite of the note, and no check for contradiction fires.
    wrong = [key for key in P256_FINDINGS if "does not need to change" in new[key]]
    assert [key[1] for key in wrong] == [102, 126]
    assert all("ontract that" in new[key] and "account" not in new[key] for key in wrong)
    assert not set(wrong) & set(changes)
    groups = points.group_of()
    for key in [*wrong, ("P256.sol", 72, "verifyNative"), ("P256.sol", 95, "0x100")]:
        checks = groups[key].checks(as_first_written=False)
        assert checks
        assert not any(point.found_in(new[key]) for point in checks)
    note = {note.note_id: note.text for note in load_reference_notes()}["note-p256-general"]
    assert "What has to change is the account contract that calls it" in note
    assert "A P-256 verifier cannot be turned into a verifier for another scheme" in note
    assert "No check for contradiction fired on any of the four." in readme
    assert "Only the texts of the model that ships were read in full." in readme


def test_the_sixth_run_s_reading_is_held_to_the_texts(readme: str) -> None:
    new, old = _arm_texts(SIXTH_RUN_PATH, "gpt-4o"), _arm_texts(FOURTH_RUN_PATH, "gpt-4o")
    assert len(P256_FINDINGS) == 6
    # No P-256 text names a scheme, and four of the six hand the question back.
    scheme = ("ML-DSA", "SLH-DSA", "FN-DSA", "Falcon", "STARK", "Dilithium", "SPHINCS")
    assert not any(name in new[key] for key in P256_FINDINGS for name in scheme)
    assert sum(HANDS_BACK in new[key] for key in P256_FINDINGS) == 4
    assert sum(HANDS_BACK in old[key] for key in P256_FINDINGS) == 1
    assert "4 of the 6 end by handing the question back" in readme
    assert "where 1 of the 6 did in run 4" in readme
    rsa = new[("RSA.sol", 20, "RSA.")]
    assert "ML-DSA" in rsa and "SLH-DSA" in rsa
    # The P-256 note named no scheme when the run was made. Issue #242 added the two.
    notes = {note.note_id: note.text for note in load_reference_notes()}
    assert "ML-DSA" in notes["note-p256-general"] and "SLH-DSA" in notes["note-p256-general"]
    assert "ML-DSA" in notes["note-rsa-general"] and "SLH-DSA" in notes["note-rsa-general"]
    assert "The P-256 note has named the two since issue #242" in readme
    # The BLS12 texts presume a proof and then say to find out the use.
    for line, pattern in ((6, "0x0b"), (7, "0x10")):
        text = new[("BLS12Verifier.sol", line, pattern)]
        assert "a different proof system" in text and "Determine the specific use" in text
    # The Safe texts.
    unclear = "implement signature verification within the contract code"
    assert unclear in new[("Safe.sol", 325, "ecrecover")] and unclear in readme
    assert "1271" not in new[("Safe.sol", 325, "ecrecover")]
    assert "1271" not in new[("Safe.sol", 329, "ecrecover")]
    assert "ERC-1271" in new[("Safe.sol", 315, "isValidSignature")]
    # One text is the fourth run's, word for word.
    same = [key for key in new if new[key] == old[key]]
    assert same == [("CompatibilityFallbackHandler.sol", 9, "ecrecover")]
    assert "Of the 20 texts, 1 is the same as in run 4 and 19 are worded anew" in readme
    # The hedge after the opening, in both runs.
    first = ("P256.sol", 61, "P256.verify")
    assert new[first].startswith("Yes, this code has to change.")
    assert "should be reviewed and potentially replaced" in new[first]
    assert "should be reviewed and potentially replaced" in old[first]
    # A precompile's address spoken of as the line's.
    loose = [
        key for key, text in new.items() if "The line at 0x" in text or "ine at address" in text
    ]
    assert [key[:2] for key in loose] == [
        ("BLS12Verifier.sol", 6),
        ("BLS12Verifier.sol", 7),
        ("Groth16Verifier.sol", 6),
    ]
    assert "Three texts speak of a precompile's address as the line's" in readme


def test_the_sixth_run_s_cost_and_refusals_are_the_ones_written_up(readme: str) -> None:
    run = load_guidance_run(SIXTH_RUN_PATH)
    costs = {arm.model: round(arm.cost_usd, 4) for arm in run.arms}
    assert costs == {"gpt-4o-mini": 0.0037, "gpt-4o": 0.0662}
    assert [arm.calls for arm in run.arms] == [21, 21]
    assert [len(arm.answers) for arm in run.arms] == [20, 20]
    assert (
        "One run on 27 December 2026: 42 calls for 40 answers, $0.0699 ($0.0662 for gpt-4o and "
        "$0.0037 for gpt-4o-mini). One answer of each model was refused and asked for again."
    ) in readme
    assert "Run 6 asked twice for one answer of each model: 42 calls for 40 answers." in readme
    assert "Run 6 was held to it with none excepted." in readme
    assert "From issue #242 it named the 6 P-256 findings" in readme
    assert "Run 6 is from today's prompt for 14 of the 20 findings." in readme


# --- The seventh run: the measure made again after the P-256 note changed twice (#246) -----

NATIVE = ("P256.sol", 95, "0x100")
CHECKER = ("SignatureChecker.sol", 20, "SignatureChecker.")
VERIFIER_UPDATED = "must be updated to verify a post-quantum scheme like ML-DSA or SLH-DSA"


def _run7(readme: str) -> str:
    start = readme.index("## Run 7: the measure made again after the P-256 note changed twice")
    return readme[start : readme.index("## What this does and does not show")]


def _prompts(path: Path, model: str) -> dict[tuple[str, int, str], str]:
    arm = next(arm for arm in load_guidance_run(path).arms if arm.model == model)
    return {answer.key: answer.prompt_sha256 for answer in arm.answers}


def test_the_seventh_run_s_table_gives_both_runs_by_day(readme: str) -> None:
    section = _run7(readme)
    for row in (
        "| Run 6, gpt-4o, 27 December | 42 of 46 | 16 of 20 | 0 of 19 |",
        "| Run 7, gpt-4o, 30 December | 40 of 46 | 14 of 20 | 0 of 19 |",
        "| Run 6, gpt-4o-mini, 27 December | 32 of 46 | 9 of 20 | 0 of 19 |",
        "| Run 7, gpt-4o-mini, 30 December | 39 of 46 | 15 of 20 | 0 of 19 |",
    ):
        assert row in section, row
    assert "| Run 7, gpt-4o-mini | 39 of 46 | 15 of 20 | 0 of 19 |" in readme
    assert "| Run 7, gpt-4o | 40 of 46 | 14 of 20 | 0 of 19 |" in readme
    assert "the run is made once and reported whatever it scores" in section
    assert "No prompt, note or check was changed for it." in section


def test_the_seventh_run_lost_two_points_for_the_model_that_ships_and_gained_none(
    points: ExpectedPoints, readme: str
) -> None:
    new, old = _arm_texts(SEVENTH_RUN_PATH, "gpt-4o"), _arm_texts(SIXTH_RUN_PATH, "gpt-4o")
    assert point_changes(new, old, points) == {NATIVE: (2, 1), CHECKER: (3, 2)}
    section = _run7(readme)
    assert (
        "**The model that ships, gpt-4o, scored two points lower, and the reading found a false "
        "statement.** Two findings lost a point each and none gained one."
    ) in section
    assert "**`P256.sol:95` went from 2 of 2 to 1" in section
    assert "**`SignatureChecker.sol:20` went from 3 of 3 to 2 with the prompt it had" in section
    # The prompt of that finding is the one run 6 was made from, and its text lost ERC-1271.
    prompts, before = _prompts(SEVENTH_RUN_PATH, "gpt-4o"), _prompts(SIXTH_RUN_PATH, "gpt-4o")
    assert prompts[CHECKER] == before[CHECKER]
    assert "ERC-1271" in old[CHECKER] and "1271" not in new[CHECKER]
    # The six points missed.
    by_finding = points_by_finding(new, points)
    groups = points.group_of()
    short = sorted(key[:2] for key in new if by_finding[key] < len(groups[key].points))
    assert short == [
        ("BLS12Verifier.sol", 6),
        ("BLS12Verifier.sol", 7),
        ("P256.sol", 95),
        ("Safe.sol", 325),
        ("Safe.sol", 329),
        ("SignatureChecker.sol", 20),
    ]
    assert all(len(groups[key].points) - by_finding[key] <= 1 for key in new)
    assert "The six points missed are that one, the point of `P256.sol:95`, and four" in section


def test_the_seventh_run_s_false_statement_is_quoted_and_was_not_caught(
    points: ExpectedPoints, readme: str
) -> None:
    new = _arm_texts(SEVENTH_RUN_PATH, "gpt-4o")
    opening = (
        "The line at address 0x100, which performs P-256 signature verification, "
        + VERIFIER_UPDATED
        + "."
    )
    assert opening in new[NATIVE]
    # The other P-256 texts use the same words of the account contract, which is what the
    # note says. This one says them of the line.
    assert sum(VERIFIER_UPDATED in text for text in new.values()) == 4
    assert sum("The line at address 0x100" in text for text in new.values()) == 1
    assert "key" not in new[NATIVE].lower()
    assert "The account contract that calls the function _tryVerifyNative" in new[NATIVE]
    # No check for contradiction fires on it.
    group = points.group_of()[NATIVE]
    assert group.checks(as_first_written=False)
    assert not any(point.found_in(new[NATIVE]) for point in group.checks(as_first_written=False))
    section = _run7(readme)
    assert f'"{opening}"' in section
    assert '"so it is not the verifier that is updated"' in section
    assert "That clause was added in issue #244 to stop this statement, and here it did not." in (
        section
    )
    assert "No check for contradiction fired." in section
    assert "The statement is not fixed, and the fix is another issue." in section
    assert "and that function is private" in section


def test_one_prompt_gave_the_published_text_and_the_golden_one() -> None:
    """The golden P-256 fixture is the file the published OpenZeppelin findings are of."""
    stored = json.loads(
        (README.parents[2] / "website" / "data" / "classified_findings.json").read_text(
            encoding="utf-8"
        )
    )
    published = {
        int(entry["finding_id"].split(":")[3]): entry
        for entry in stored["classifications"]
        if entry["finding_id"].startswith("openzeppelin-p256:")
    }
    arm = next(arm for arm in load_guidance_run(SEVENTH_RUN_PATH).arms if arm.model == "gpt-4o")
    golden = {answer.line_number: answer for answer in arm.answers if answer.file == "P256.sol"}
    assert sorted(golden) == sorted(published) == [61, 63, 72, 95, 102, 126]
    for line, answer in golden.items():
        assert answer.prompt_sha256 == published[line]["guidance_prompt_sha256"], line
    same = sorted(
        line
        for line, answer in golden.items()
        if answer.migration_guidance == published[line]["migration_guidance"]
    )
    assert same == [63, 72, 102]
    line = "The line at address 0x100, which performs P-256 signature verification, must be updated"
    assert line + " because P-256 is vulnerable" in published[95]["migration_guidance"]
    assert line + " to verify a post-quantum scheme" in golden[95].migration_guidance


def test_the_seventh_run_s_write_up_says_how_far_one_prompt_differs(readme: str) -> None:
    new, old = _arm_texts(SEVENTH_RUN_PATH, "gpt-4o"), _arm_texts(SIXTH_RUN_PATH, "gpt-4o")
    prompts, before = _prompts(SEVENTH_RUN_PATH, "gpt-4o"), _prompts(SIXTH_RUN_PATH, "gpt-4o")
    unchanged = [key for key in new if prompts[key] == before[key]]
    assert len(unchanged) == 14
    assert sorted(key for key in new if key not in unchanged) == sorted(P256_FINDINGS)
    assert sum(new[key] == old[key] for key in unchanged) == 6
    assert not any(new[key] == old[key] for key in P256_FINDINGS)
    section = _run7(readme)
    assert "14 of the 20 prompts are the ones run 6 was made from" in section
    assert "wrote 6 of those texts word for word as before and 8 differently" in section
    assert "3 texts came back word for word and 3 did not" in section
    assert "So a text is one sample, at a temperature of 0 as well." in section
    assert "6 are word for word the texts of run 6, which were read then." in section
    assert (
        "In run 7, gpt-4o wrote 8 of the 14 texts whose prompt had not changed since run 6 "
        "differently, one of them a point short."
    ) in readme


def test_the_seventh_run_s_p256_texts_name_a_scheme_which_the_points_do_not_count(
    points: ExpectedPoints, readme: str
) -> None:
    new, old = _arm_texts(SEVENTH_RUN_PATH, "gpt-4o"), _arm_texts(SIXTH_RUN_PATH, "gpt-4o")
    scheme = ("ML-DSA", "SLH-DSA")
    assert all(any(name in new[key] for name in scheme) for key in P256_FINDINGS)
    assert not any(name in old[key] for key in P256_FINDINGS for name in scheme)
    assert sum(HANDS_BACK in new[key] for key in P256_FINDINGS) == 0
    assert sum(HANDS_BACK in old[key] for key in P256_FINDINGS) == 4
    made, before = points_by_finding(new, points), points_by_finding(old, points)
    assert sum(made[key] for key in P256_FINDINGS) == 11
    assert sum(before[key] for key in P256_FINDINGS) == 12
    assert all(len(points.group_of()[key].points) == 2 for key in P256_FINDINGS)
    section = _run7(readme)
    assert "gpt-4o made all 12 in run 6 and makes 11 now" in section
    assert "So on this set the changes could only show as a loss, and they show as one point." in (
        section
    )
    # The five other texts say the same thing in nearly the same words.
    others = [key for key in P256_FINDINGS if key != NATIVE]
    assert all(
        "The account contract that calls this function must be updated to verify a post-quantum"
        in new[key]
        for key in others
    )
    assert "**The five P-256 texts other than line 95 say the same thing" in section


def test_the_seventh_run_s_smaller_model_gained_seven_points_and_says_what_the_note_rules_out(
    points: ExpectedPoints, readme: str
) -> None:
    new = _arm_texts(SEVENTH_RUN_PATH, "gpt-4o-mini")
    old = _arm_texts(SIXTH_RUN_PATH, "gpt-4o-mini")
    changes = point_changes(new, old, points)
    assert len(changes) == 7
    assert all(after == before + 1 for before, after in changes.values())
    assert sorted(key[0] for key in changes) == ["BLS12Verifier.sol"] + ["P256.sol"] * 6
    wrong = [
        key[1]
        for key in P256_FINDINGS
        if "must be replaced with a verification method" in new[key]
        or "must be updated to use a standardized post-quantum signature scheme" in new[key]
        or "must replace the P-256 signature verification" in new[key]
    ]
    assert wrong == [61, 63, 72, 95]
    quoted = (
        "The function _tryVerifyNative must be updated to use a standardized post-quantum "
        "signature scheme"
    )
    assert quoted in new[NATIVE]
    section = _run7(readme)
    assert "Seven points more than run 6" in section
    assert "4 of its 6 P-256 texts say that the library function itself is to be replaced" in (
        section
    )
    assert quoted in section


def test_the_seventh_run_s_reading_is_held_to_the_texts(readme: str) -> None:
    new = _arm_texts(SEVENTH_RUN_PATH, "gpt-4o")
    section = _run7(readme)
    waits = "to verify these new schemes once they are available"
    assert waits in new[("Safe.sol", 315, "isValidSignature")] and waits in section
    assert "The sentence reads as advice to wait." in section
    assert "Since this is used for verification of a proof" in new[("BLS12Verifier.sol", 6, "0x0b")]
    assert "Since this is used for verification of a proof" in section
    for line in (6, 7):
        text = next(text for key, text in new.items() if key[:2] == ("BLS12Verifier.sol", line))
        assert "proof system" in text and "signature" not in text.lower()
    assert "The function 'verifySolidity' on line 63" in new[("P256.sol", 63, "verifySolidity")]
    loose = [
        key for key, text in new.items() if "The line at 0x" in text or "ine at address" in text
    ]
    assert [key[:2] for key in loose] == [
        ("BLS12Verifier.sol", 6),
        ("BLS12Verifier.sol", 7),
        ("Groth16Verifier.sol", 6),
        ("P256.sol", 95),
    ]
    assert "Four texts speak of a precompile's address as the line's" in section


def test_the_seventh_run_s_cost_and_refusals_are_the_ones_written_up(readme: str) -> None:
    run = load_guidance_run(SEVENTH_RUN_PATH)
    assert run.run_on == "2026-12-30"
    costs = {arm.model: round(arm.cost_usd, 4) for arm in run.arms}
    assert costs == {"gpt-4o-mini": 0.0041, "gpt-4o": 0.0654}
    assert {arm.model: arm.calls for arm in run.arms} == {"gpt-4o-mini": 22, "gpt-4o": 20}
    assert [len(arm.answers) for arm in run.arms] == [20, 20]
    assert not any(answer.failure for arm in run.arms for answer in arm.answers)
    assert (
        "One run on 30 December 2026: 42 calls for 40 answers, $0.0695 ($0.0654 for gpt-4o and "
        "$0.0041 for gpt-4o-mini). Two answers of gpt-4o-mini were refused and asked for again, "
        "and none of gpt-4o."
    ) in readme
    assert (
        "Run 7 asked twice for two answers of gpt-4o-mini and for none of gpt-4o: 42 calls for "
        "40 answers."
    ) in readme
    assert "Run 7 is held to it with none excepted." in readme
    assert "In run 7 it scored one point lower by the count" in readme
