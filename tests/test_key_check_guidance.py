"""Tests for the measure of guidance on key-only checks (``evals/key_check_guidance.py``)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.guidance_quality import Point
from evals.key_check_guidance import (
    BEFORE_PATH,
    GUIDANCE_DIR,
    POINTS_PATH,
    ExpectedOfFinding,
    KeyCheckGuidanceError,
    KeyCheckPoints,
    KeyCheckScore,
    TextsBefore,
    format_score,
    is_better,
    load_before,
    load_points,
    main,
    score_texts,
    stored_texts,
)
from pydantic import ValidationError

from llm.guidance import MAX_GUIDANCE_CHARS

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "website" / "data"


def _point(pattern: str = "ERC-1271", says: str = "It names the standard.") -> dict[str, object]:
    return {"says": says, "pattern": pattern}


def _points(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "written_on": "2026-12-26",
        "written_before_any_guidance_call": True,
        "findings": [
            {"finding_id": "a", "points": [_point(), _point("owner")], "must_not": []},
            {"finding_id": "b", "points": [_point()], "must_not": [_point("new parameter")]},
        ],
    }
    payload.update(overrides)
    return payload


def _score(**overrides: int) -> KeyCheckScore:
    fields = {
        "findings": 2,
        "written": 2,
        "points": 3,
        "points_made": 2,
        "every_point_made": 1,
        "checked_for_contradiction": 1,
        "contradictions": 0,
    }
    fields.update(overrides)
    return KeyCheckScore(**fields)


# --- The models --------------------------------------------------------------------------


def test_points_round_trip_through_json() -> None:
    points = KeyCheckPoints.model_validate(_points())
    assert KeyCheckPoints.model_validate_json(points.model_dump_json()) == points


def test_must_not_defaults_to_nothing_when_omitted() -> None:
    expected = ExpectedOfFinding.model_validate({"finding_id": "a", "points": [_point()]})
    assert expected.must_not == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"written_on": "26 December 2026"},
        {"written_on": "2026-12-32"},
        {"written_on": None},
        {"written_before_any_guidance_call": "perhaps"},
        {"findings": []},
        {"findings": [{"finding_id": "", "points": [_point()]}]},
        {"findings": [{"finding_id": "a", "points": []}]},
        {"findings": [{"finding_id": "a", "points": [_point("(")]}]},
        {"findings": [{"finding_id": "a", "points": [_point(says="")]}]},
        {"findings": [{"finding_id": "a" * 301, "points": [_point()]}]},
        {"findings": [{"finding_id": "a", "points": [_point()] * 9}]},
        {"findings": [{"finding_id": "a", "points": [_point()], "must_not": [_point("[")]}]},
        {"findings": [{"finding_id": "a", "points": [_point()], "group": "X"}]},
        {"unknown": 1},
    ],
)
def test_points_that_cannot_be_used_are_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        KeyCheckPoints.model_validate(_points(**overrides))


def test_a_finding_listed_twice_is_refused() -> None:
    twice = [{"finding_id": "a", "points": [_point()]}] * 2
    with pytest.raises(ValidationError, match="listed twice"):
        KeyCheckPoints.model_validate(_points(findings=twice))


def _before(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "recorded_on": "2026-12-26",
        "recorded_from": "the published data",
        "texts": {"a": "A text."},
    }
    payload.update(overrides)
    return payload


def test_texts_before_round_trip_through_json() -> None:
    before = TextsBefore.model_validate(_before())
    assert TextsBefore.model_validate_json(before.model_dump_json()) == before


@pytest.mark.parametrize(
    "overrides",
    [
        {"recorded_on": "yesterday"},
        {"recorded_from": ""},
        {"recorded_from": "f" * 301},
        {"texts": {}},
        {"texts": {"a": ""}},
        {"texts": {"": "A text."}},
        {"texts": {"a" * 301: "A text."}},
        {"texts": {"a": "t" * (MAX_GUIDANCE_CHARS + 1)}},
        {"texts": {"a": 1}},
        {"extra": True},
    ],
)
def test_texts_before_that_cannot_be_used_are_refused(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        TextsBefore.model_validate(_before(**overrides))


# --- Scoring -----------------------------------------------------------------------------


def test_a_text_is_scored_point_by_point_without_regard_to_case() -> None:
    points = KeyCheckPoints.model_validate(_points())
    score = score_texts({"a": "Ask OWNER through erc-1271.", "b": "Use ERC-1271."}, points)
    assert score == _score(points_made=3, every_point_made=2)


def test_a_missing_or_empty_text_makes_no_point_and_is_not_written() -> None:
    points = KeyCheckPoints.model_validate(_points())
    score = score_texts({"a": "", "c": "ERC-1271 owner"}, points)
    assert score == _score(written=0, points_made=0, every_point_made=0)


def test_a_finding_with_no_text_makes_no_point_even_one_an_empty_text_would_match() -> None:
    points = KeyCheckPoints.model_validate(
        _points(findings=[{"finding_id": "a", "points": [_point("x*")], "must_not": []}])
    )
    assert score_texts({}, points).points_made == 0
    assert score_texts({"a": "Anything."}, points).points_made == 1


def test_a_contradiction_is_counted_once_for_a_finding() -> None:
    points = KeyCheckPoints.model_validate(_points())
    score = score_texts({"b": "It needs a new parameter. A new parameter, with ERC-1271."}, points)
    assert (score.contradictions, score.checked_for_contradiction) == (1, 1)
    assert score.written == 1


def test_new_guidance_is_better_only_with_more_points_all_written_and_nothing_contradicted() -> (
    None
):
    old = _score()
    assert is_better(_score(points_made=3, every_point_made=2), old)
    assert not is_better(_score(points_made=2), old)
    assert not is_better(_score(points_made=3, every_point_made=0), old)
    assert not is_better(_score(points_made=3, written=1), old)
    assert not is_better(_score(points_made=3, contradictions=1), old)
    # A contradiction in the old guidance does not excuse one in the new.
    assert not is_better(_score(points_made=3, contradictions=1), _score(contradictions=1))


def test_a_score_is_written_on_one_line() -> None:
    assert format_score("now", _score()) == (
        "now: 2 of 3 points, every point for 1 of 2 findings, 0 of 1 contradicted"
    )


# --- The stored texts --------------------------------------------------------------------


def _stored(tmp_path: Path, name: str, payload: object) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_stored_texts_are_read_by_finding_id_from_every_file(tmp_path: Path) -> None:
    first = _stored(
        tmp_path, "a.json", {"classifications": [{"finding_id": "a", "migration_guidance": "A."}]}
    )
    second = _stored(
        tmp_path, "b.json", {"classifications": [{"finding_id": "b", "migration_guidance": "B."}]}
    )
    assert stored_texts((first, second)) == {"a": "A.", "b": "B."}


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"classifications": {}},
        {"classifications": ["a"]},
        {"classifications": [{"finding_id": "a"}]},
        {"classifications": [{"finding_id": 1, "migration_guidance": "A."}]},
        {"classifications": [{"finding_id": "a", "migration_guidance": None}]},
        {
            "classifications": [
                {"finding_id": "a", "migration_guidance": "A."},
                {"finding_id": "a", "migration_guidance": "B."},
            ]
        },
    ],
)
def test_stored_texts_that_cannot_be_read_are_refused(tmp_path: Path, payload: object) -> None:
    with pytest.raises(KeyCheckGuidanceError):
        stored_texts((_stored(tmp_path, "a.json", payload),))


# --- The committed points ----------------------------------------------------------------


def _noted() -> set[str]:
    """The published findings the scanner wrote a key-check note for."""
    index = json.loads((DATA / "findings_index.json").read_text(encoding="utf-8"))
    samples = json.loads((DATA / "sample_scans.json").read_text(encoding="utf-8"))
    ids = {
        finding["finding_id"]
        for entry in index["entries"]
        for finding in entry["findings"]
        if finding["key_check_note"]
    }
    ids |= {
        f"{name}:{finding['line_number']}:{finding['matched_pattern']}"
        for name, report in samples.items()
        for finding in report["findings"]
        if finding["key_check_note"] and name not in TRACKED_SAMPLES
    }
    return ids


# Samples added after the points were written (issue #232). Each is a copy of a tracked
# file, so its finding is a tracked finding shown a second time, with the same guidance,
# and is scored once, under the tracked finding's id.
TRACKED_SAMPLES = {"ValidatorAnnounce.sol", "Forwarder.sol", "OCR2Base.sol"}


def test_a_sample_that_is_a_tracked_finding_has_the_guidance_scored_for_that_finding() -> None:
    texts = stored_texts()
    scored = {expected.finding_id for expected in load_points().findings}
    for name, line, pattern in (
        ("ValidatorAnnounce.sol", 74, "ECDSA."),
        ("Forwarder.sol", 47, "ECDSA."),
        ("OCR2Base.sol", 328, "ecrecover"),
    ):
        (tracked,) = [found for found in scored if found.endswith(f":{name}:{line}:{pattern}")]
        assert texts[f"{name}:{line}:{pattern}"] == texts[tracked]


def test_the_points_cover_exactly_the_published_findings_with_a_key_check_note() -> None:
    points = load_points()
    assert points.written_on == "2026-12-26"
    assert points.written_before_any_guidance_call is True
    assert {expected.finding_id for expected in points.findings} == _noted()
    assert len(points.findings) == 9
    assert sum(len(expected.points) for expected in points.findings) == 16
    assert sum(bool(expected.must_not) for expected in points.findings) == 3


def test_every_committed_pattern_matches_a_wording_and_not_an_empty_text() -> None:
    for expected in load_points().findings:
        for point in (*expected.points, *expected.must_not):
            assert isinstance(point, Point)
            assert not point.found_in("")
            assert not point.found_in("Yes, this code has to change.")


def test_the_texts_before_are_for_the_findings_that_have_points() -> None:
    before = load_before()
    assert set(before) == {expected.finding_id for expected in load_points().findings}
    assert set(before) <= set(stored_texts())
    assert BEFORE_PATH.name == "key_check_before.json"
    assert POINTS_PATH.name == "key_check_points.json"


def test_the_guidance_before_made_seven_points_and_contradicted_the_scanner_once() -> None:
    score = score_texts(load_before(), load_points())
    assert score == KeyCheckScore(
        findings=9,
        written=9,
        points=16,
        points_made=7,
        every_point_made=1,
        checked_for_contradiction=3,
        contradictions=1,
    )


def test_main_prints_both_scores_and_makes_no_call(capsys: pytest.CaptureFixture[str]) -> None:
    assert main() == 0
    lines = capsys.readouterr().out.splitlines()
    assert (
        lines[0] == "before: 7 of 16 points, every point for 1 of 9 findings, 1 of 3 contradicted"
    )
    assert lines[1] == "now: 11 of 16 points, every point for 4 of 9 findings, 0 of 3 contradicted"
    assert lines[2] == "now is better than before"
    assert len(lines) == 3


def test_the_guidance_now_makes_eleven_points_and_contradicts_nothing() -> None:
    points = load_points()
    now = score_texts(stored_texts(), points)
    assert now == KeyCheckScore(
        findings=9,
        written=9,
        points=16,
        points_made=11,
        every_point_made=4,
        checked_for_contradiction=3,
        contradictions=0,
    )
    assert is_better(now, score_texts(load_before(), points))


def test_no_text_now_names_the_signer_the_code_expects() -> None:
    """The limit the write-up states: the five points still missed are all this one."""
    texts = stored_texts()
    missed = [
        point.says
        for expected in load_points().findings
        for point in expected.points
        if not point.found_in(texts[expected.finding_id])
    ]
    assert len(missed) == 5
    assert all("the signer the code expects, as the one to ask" in says for says in missed)


def test_every_text_before_was_replaced_by_the_run() -> None:
    texts = stored_texts()
    assert all(texts[finding_id] != text for finding_id, text in load_before().items())


def test_the_write_up_gives_the_scores_the_spend_and_the_limit() -> None:
    readme = " ".join((GUIDANCE_DIR / "README.md").read_text(encoding="utf-8").split())
    assert "## Key-only checks: guidance written from what the scanner read" in readme
    assert "| Before | 7 of 16 | 1 of 9 | 1 of 3 |" in readme
    assert "| After | 11 of 16 | 4 of 9 | 0 of 3 |" in readme
    assert "9 calls for 9 answers, $0.0350" in readme
    assert "None of the five texts names it." in readme
    assert "It was written on 26 December 2026, before any call" in readme
    assert "Read strictly, the score is 10 of 16." in readme
