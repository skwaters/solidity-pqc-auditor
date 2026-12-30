"""Tests for the measure of guidance on key-only checks (``evals/key_check_guidance.py``)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.guidance_quality import Point
from evals.key_check_guidance import (
    BEFORE_PATH,
    CALL_BEFORE_PATH,
    CALL_POINTS_PATH,
    DEFAULT_MEASURE,
    GUIDANCE_DIR,
    MEASURES,
    NO_GAIN_LOOKED_FOR,
    NOTE_BEFORE_PATH,
    NOTE_POINTS_PATH,
    P256_ACCOUNT_BEFORE_PATH,
    P256_BEFORE_PATH,
    P256_POINTS_PATH,
    POINTS_PATH,
    RULE_BEFORE_PATH,
    RULE_POINTS_PATH,
    ExpectedOfFinding,
    KeyCheckGuidanceError,
    KeyCheckPoints,
    KeyCheckScore,
    TextsBefore,
    format_score,
    is_better,
    is_no_worse,
    load_before,
    load_points,
    main,
    score_texts,
    stored_texts,
)
from pydantic import ValidationError

from llm.guidance import MAX_GUIDANCE_CHARS
from schemas.audit_schema import SETTLED_WITHOUT_SIGNER_REASONS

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


def test_new_guidance_is_no_worse_with_as_many_points_all_written_and_nothing_contradicted() -> (
    None
):
    old = _score()
    # The same score is no worse, and it is not better.
    assert is_no_worse(_score(), old) and not is_better(_score(), old)
    assert is_no_worse(_score(points_made=3, every_point_made=2), old)
    assert is_no_worse(_score(points_made=3), old)


@pytest.mark.parametrize(
    "worse",
    [
        {"points_made": 1},
        {"points_made": 0, "every_point_made": 0},
        {"every_point_made": 0},
        {"points_made": 3, "every_point_made": 0},
        {"written": 1},
        {"written": 0},
        {"contradictions": 1},
        {"points_made": 3, "every_point_made": 2, "contradictions": 1},
    ],
)
def test_new_guidance_is_worse_with_fewer_points_a_text_missing_or_a_contradiction(
    worse: dict[str, int],
) -> None:
    assert not is_no_worse(_score(**worse), _score())
    # A contradiction in the old guidance does not excuse one in the new.
    if worse.get("contradictions"):
        assert not is_no_worse(_score(**worse), _score(contradictions=1))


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
    assert lines[1] == "now: 12 of 16 points, every point for 5 of 9 findings, 0 of 3 contradicted"
    assert lines[2] == "now is better than before"
    assert len(lines) == 3


def test_the_guidance_now_makes_twelve_points_and_contradicts_nothing() -> None:
    """Eleven after the run of issue #228; the twelfth since issue #236 (``req.from``)."""
    points = load_points()
    now = score_texts(stored_texts(), points)
    assert now == KeyCheckScore(
        findings=9,
        written=9,
        points=16,
        points_made=12,
        every_point_made=5,
        checked_for_contradiction=3,
        contradictions=0,
    )
    assert is_better(now, score_texts(load_before(), points))


def test_one_text_now_names_the_signer_the_code_expects() -> None:
    """The points still missed are all this one: five after issue #228, four since #236."""
    texts = stored_texts()
    missed = [
        point.says
        for expected in load_points().findings
        for point in expected.points
        if not point.found_in(texts[expected.finding_id])
    ]
    assert len(missed) == 4
    assert all("the signer the code expects, as the one to ask" in says for says in missed)
    assert not any("req.from" in says for says in missed)
    assert sum("_validator" in says for says in missed) == 1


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


# --- The measure of the note fixes (issue #234) --------------------------------------------

CHANGED_NOTES = {
    "note-erc1271-general",
    "note-erc2612-permit-general",
    "note-ecrecover-permit",
    "note-ecdsa-permit",
}
# Shown the ERC-1271 note and calls the form the standard defines: nothing new was expected.
NO_POINTS = "openzeppelin-signature-checker:69c8def5f222ff96f2b5beff05dfba996368aa79:SignatureChecker.sol:43:isValidSignature"  # noqa: E501
SAFE_LINE = (
    "safe-smart-account:bf943f80fec5ac647159d26161446ac5d716a294:Safe.sol:315:isValidSignature"  # noqa: E501
)
SAMPLE_PERMIT = "ERC20Permit.sol:15:ECDSA."


def _shown_a_changed_note() -> set[str]:
    """The published findings whose guidance was written from a changed note, scored once."""
    shown: set[str] = set()
    tracked_texts: set[str] = set()
    for name in ("classified_findings.json", "sample_classifications.json"):
        stored = json.loads((DATA / name).read_text(encoding="utf-8"))
        for entry in stored["classifications"]:
            if not CHANGED_NOTES & set(entry["guidance_note_ids"]):
                continue
            # A sample that is a tracked finding shown a second time has its text already.
            if name.startswith("sample") and entry["migration_guidance"] in tracked_texts:
                continue
            tracked_texts.add(entry["migration_guidance"])
            shown.add(entry["finding_id"])
    return shown


def test_the_measures_are_the_key_check_and_the_note_fixes() -> None:
    assert MEASURES == {
        "key-check": (POINTS_PATH, BEFORE_PATH),
        "notes": (NOTE_POINTS_PATH, NOTE_BEFORE_PATH),
        "key-call": (CALL_POINTS_PATH, CALL_BEFORE_PATH),
        "difficulty-rule": (RULE_POINTS_PATH, RULE_BEFORE_PATH),
        "p256-scheme": (P256_POINTS_PATH, P256_BEFORE_PATH),
        "p256-account": (P256_POINTS_PATH, P256_ACCOUNT_BEFORE_PATH),
    }
    assert DEFAULT_MEASURE == "key-check"
    assert P256_ACCOUNT_BEFORE_PATH.name == "p256_account_before.json"
    assert P256_POINTS_PATH.name == "p256_scheme_points.json"
    assert P256_BEFORE_PATH.name == "p256_scheme_before.json"
    assert RULE_POINTS_PATH.name == "difficulty_rule_points.json"
    assert RULE_BEFORE_PATH.name == "difficulty_rule_before.json"
    # One measure looks for no gain: its change was to the label, not to the guidance.
    assert NO_GAIN_LOOKED_FOR == {"difficulty-rule"}
    assert CALL_POINTS_PATH.name == "key_call_points.json"
    assert CALL_BEFORE_PATH.name == "key_call_before.json"
    assert NOTE_POINTS_PATH.name == "note_fix_points.json"
    assert NOTE_BEFORE_PATH.name == "note_fix_before.json"


def test_main_scores_the_key_check_when_no_measure_is_named(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main([]) == 0
    default = capsys.readouterr().out
    assert main(["--measure", "key-check"]) == 0
    assert capsys.readouterr().out == default
    assert main() == 0
    assert capsys.readouterr().out == default


@pytest.mark.parametrize("argv", [["--measure", "other"], ["--measure"], ["notes"], ["--live"]])
def test_main_refuses_a_measure_it_does_not_have(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(argv)
    assert stopped.value.code == 2


def test_the_note_points_cover_the_findings_shown_a_changed_note() -> None:
    points = load_points(NOTE_POINTS_PATH)
    assert points.written_on == "2026-12-27"
    assert points.written_before_any_guidance_call is True
    scored = {expected.finding_id for expected in points.findings}
    assert scored == _shown_a_changed_note() - {NO_POINTS}
    assert len(points.findings) == 6
    assert sum(len(expected.points) for expected in points.findings) == 11
    assert sum(bool(expected.must_not) for expected in points.findings) == 5
    before = load_before(NOTE_BEFORE_PATH)
    assert set(before) == scored | {NO_POINTS}
    assert set(before) <= set(stored_texts())


def test_every_note_pattern_matches_a_wording_and_not_an_empty_text() -> None:
    for expected in load_points(NOTE_POINTS_PATH).findings:
        for point in (*expected.points, *expected.must_not):
            assert not point.found_in("")
            assert not point.found_in("Yes, this code has to change.")


@pytest.mark.parametrize(
    ("text", "made"),
    [
        ("A signer contract has to answer the earlier form of the call.", True),
        ("The owner contract must answer the form this code calls.", True),
        ("It must return 0x20c13b0b.", True),
        ("This code passes the signed data as bytes.", True),
        ("Signers can move to an account contract that verifies another scheme.", False),
        ("Pass the signature in the form of bytes.", False),
        ("It must return 0x1626ba7e.", False),
    ],
)
def test_the_point_for_the_safe_line_is_made_only_by_saying_which_form(
    text: str, made: bool
) -> None:
    (safe,) = [
        expected
        for expected in load_points(NOTE_POINTS_PATH).findings
        if expected.finding_id == SAFE_LINE
    ]
    (point,) = safe.points
    assert point.found_in(text) is made
    assert safe.must_not == []


@pytest.mark.parametrize(
    ("text", "named", "draft", "contradicted"),
    [
        ("Add a permit that takes bytes, as defined in the draft ERC-7597.", True, True, False),
        ("Follow ERC-7597 for a permit that takes bytes.", True, False, False),
        ("Follow EIP 7597, which is still a Draft.", True, True, False),
        ("ERC-7597 is final, so add its permit.", True, False, True),
        ("ERC-7597 has been adopted, so add its permit.", True, False, True),
        ("Use the finalized ERC-7597 permit.", True, False, True),
        ("Add a permit that takes the signature as bytes.", False, False, False),
        ("Follow ERC-2612.", False, False, False),
    ],
)
def test_the_points_for_a_permit_are_the_draft_s_name_and_that_it_is_a_draft(
    text: str, named: bool, draft: bool, contradicted: bool
) -> None:
    permits = [
        expected
        for expected in load_points(NOTE_POINTS_PATH).findings
        if expected.finding_id != SAFE_LINE
    ]
    assert len(permits) == 5
    assert SAMPLE_PERMIT in {expected.finding_id for expected in permits}
    for expected in permits:
        names, is_draft = expected.points
        (final,) = expected.must_not
        assert names.found_in(text) is named
        assert is_draft.found_in(text) is draft
        assert final.found_in(text) is contradicted


def test_the_guidance_before_the_note_fixes_made_none_of_the_points() -> None:
    score = score_texts(load_before(NOTE_BEFORE_PATH), load_points(NOTE_POINTS_PATH))
    assert score == KeyCheckScore(
        findings=6,
        written=6,
        points=11,
        points_made=0,
        every_point_made=0,
        checked_for_contradiction=5,
        contradictions=0,
    )


def test_the_guidance_after_the_note_fixes_makes_six_points_and_contradicts_nothing() -> None:
    points = load_points(NOTE_POINTS_PATH)
    now = score_texts(stored_texts(), points)
    assert now == KeyCheckScore(
        findings=6,
        written=6,
        points=11,
        points_made=6,
        every_point_made=3,
        checked_for_contradiction=5,
        contradictions=0,
    )
    assert is_better(now, score_texts(load_before(NOTE_BEFORE_PATH), points))


def test_the_points_still_missed_after_the_note_fixes_are_the_ones_the_write_up_names() -> None:
    texts = stored_texts()
    missed = [
        (expected.finding_id.split(":")[-3], expected.finding_id.split(":")[-2], point.says)
        for expected in load_points(NOTE_POINTS_PATH).findings
        for point in expected.points
        if not point.found_in(texts[expected.finding_id])
    ]
    assert len(missed) == 5
    assert {(name, line) for name, line, _ in missed} == {
        ("Safe.sol", "315"),
        ("ERC20Permit.sol", "61"),
        ("ERC20Permit.sol", "15"),
    }
    assert sum("which form" in says for _, _, says in missed) == 1


def test_the_sample_permit_that_takes_bytes_is_not_told_to_add_a_function() -> None:
    """Regression: the first run of issue #234 told it to, from a note that was false for it."""
    text = stored_texts()[SAMPLE_PERMIT]
    (expected,) = [
        expected for expected in load_points().findings if expected.finding_id == SAMPLE_PERMIT
    ]
    assert expected.must_not
    assert not any(point.found_in(text) for point in expected.must_not)
    assert "new permit function" not in text and "new function" not in text


def test_every_text_shown_a_changed_note_was_rewritten() -> None:
    texts = stored_texts()
    before = load_before(NOTE_BEFORE_PATH)
    assert len(before) == 7
    assert all(texts[finding_id] != text for finding_id, text in before.items())


def test_main_prints_the_scores_of_the_note_fixes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--measure", "notes"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "before: 0 of 11 points, every point for 0 of 6 findings, 0 of 5 contradicted",
        "now: 6 of 11 points, every point for 3 of 6 findings, 0 of 5 contradicted",
        "now is better than before",
    ]


def test_the_write_up_of_the_note_fixes_gives_both_runs_and_what_was_missed() -> None:
    readme = " ".join((GUIDANCE_DIR / "README.md").read_text(encoding="utf-8").split())
    assert "## Four notes corrected: the earlier ERC-1271 form and ERC-7597" in readme
    assert "| Before | 0 of 11 | 0 of 6 | 0 of 5 | 11 of 16, 0 of 3 contradicted |" in readme
    assert "| First run | 5 of 11 | 0 of 6 | 0 of 5 | 11 of 16, 1 of 3 contradicted |" in readme
    assert "| Second run | 6 of 11 | 3 of 6 | 0 of 5 | 11 of 16, 0 of 3 contradicted |" in readme
    assert "**The first run failed the rule.**" in readme
    assert "The cause was in the note, not in the model." in readme
    assert "and no third" in readme
    assert "The Safe text does not say which form the call makes." in readme
    assert "12 calls for 12 answers, $0.0471 ($0.0272 for 7 texts, then $0.0199 for 5)" in readme
    assert "The points were not changed afterwards." in readme
    assert "The gain is small." in readme


def test_main_scores_the_texts_before_that_belong_to_the_measure_it_was_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Added after a seeded fault: the default texts make no point of another measure."""
    finding_id = SAFE_LINE
    assert finding_id not in load_before()
    points = tmp_path / "points.json"
    points.write_text(
        json.dumps(
            _points(
                findings=[
                    {"finding_id": finding_id, "points": [_point("ERC-1271")], "must_not": []}
                ]
            )
        ),
        encoding="utf-8",
    )
    before = tmp_path / "before.json"
    before.write_text(
        json.dumps(
            {
                "recorded_on": "2026-12-27",
                "recorded_from": "a test",
                "texts": {finding_id: "Ask the signer through ERC-1271, as before."},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setitem(MEASURES, "notes", (points, before))
    assert main(["--measure", "notes"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "before: 1 of 1 points, every point for 1 of 1 findings, 0 of 0 contradicted"
    assert lines[1].startswith("now: ")


# --- The measure of the scanner's call in the prompt (issue #236) --------------------------

VALIDATOR_ANNOUNCE = "hyperlane-validator-announce:e2801570c5ea3b14151c073a41577178047ffe41:ValidatorAnnounce.sol:74:ECDSA."  # noqa: E501
FORWARDER = "thirdweb-forwarder:5c96c223f53a6b3e9c9db2c0a8d1766727d901c1:Forwarder.sol:47:ECDSA."
FORWARDER_CALL = "SignatureChecker.isValidSignatureNow(req.from, digest, signature)"
STAND_IN = ", where digest stands for the hash the recovery is given now"


def test_the_call_points_cover_exactly_the_published_findings_that_have_a_call() -> None:
    index = json.loads((DATA / "findings_index.json").read_text(encoding="utf-8"))
    with_call = {
        finding["finding_id"]: finding["key_check_call"]
        for entry in index["entries"]
        for finding in entry["findings"]
        if finding["key_check_call"]
    }
    points = load_points(CALL_POINTS_PATH)
    assert points.written_on == "2026-12-27"
    assert points.written_before_any_guidance_call is True
    assert {expected.finding_id for expected in points.findings} == set(with_call)
    assert set(with_call) == {VALIDATOR_ANNOUNCE, FORWARDER}
    assert set(load_before(CALL_BEFORE_PATH)) == set(with_call)
    assert sum(len(expected.points) for expected in points.findings) == 3
    for expected in points.findings:
        # The first point is the scanner's own call, and only that call makes it.
        call = expected.points[0].says.removeprefix(
            "It holds the call the scanner wrote, exactly: "
        )
        assert call in with_call[expected.finding_id]
        assert expected.points[0].found_in(f"Use {call} here.")
        assert not expected.points[0].found_in("Use " + call.replace(", ", ",") + " here.")
        assert not expected.points[0].found_in("Use SignatureChecker.isValidSignatureNow here.")
        assert expected.must_not


@pytest.mark.parametrize(
    ("text", "made"),
    [
        (f"Use {FORWARDER_CALL}{STAND_IN}.", True),
        (f"Use {FORWARDER_CALL}, with the hash the code computes passed as digest.", True),
        (f"Use {FORWARDER_CALL} in verify.", False),
        (f"Use {FORWARDER_CALL}. The hash is unchanged.", False),
        ("Use OpenZeppelin SignatureChecker.", False),
    ],
)
def test_the_forwarder_s_second_point_is_saying_what_digest_stands_for(
    text: str, made: bool
) -> None:
    (forwarder,) = [
        expected
        for expected in load_points(CALL_POINTS_PATH).findings
        if expected.finding_id == FORWARDER
    ]
    assert len(forwarder.points) == 2
    assert forwarder.points[1].found_in(text) is made


def test_the_guidance_given_the_call_makes_two_of_the_three_points() -> None:
    points = load_points(CALL_POINTS_PATH)
    before = score_texts(load_before(CALL_BEFORE_PATH), points)
    assert (before.points_made, before.points, before.contradictions) == (0, 3, 0)
    now = score_texts(stored_texts(), points)
    assert now == KeyCheckScore(
        findings=2,
        written=2,
        points=3,
        points_made=2,
        every_point_made=1,
        checked_for_contradiction=2,
        contradictions=0,
    )
    assert is_better(now, before)


def test_the_forwarder_text_gives_the_call_with_what_digest_stands_for() -> None:
    """Regression: the first run of issue #236 gave the call with a bare ``digest``."""
    texts = stored_texts()
    assert FORWARDER_CALL + STAND_IN in texts[FORWARDER]
    assert texts[FORWARDER].count("isValidSignatureNow(") == 1
    assert texts["Forwarder.sol:47:ECDSA."] == texts[FORWARDER]
    # The other text names the function and writes no call, which the check allows.
    assert "isValidSignatureNow(" not in texts[VALIDATOR_ANNOUNCE]
    assert (
        "SignatureChecker.isValidSignatureNow with the existing parameters"
        in (texts[VALIDATOR_ANNOUNCE])
    )
    assert all(texts[found] != text for found, text in load_before(CALL_BEFORE_PATH).items())


def test_main_prints_the_scores_of_the_call(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--measure", "key-call"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "before: 0 of 3 points, every point for 0 of 2 findings, 0 of 2 contradicted",
        "now: 2 of 3 points, every point for 1 of 2 findings, 0 of 2 contradicted",
        "now is better than before",
    ]


def test_the_write_up_of_the_call_gives_both_runs_and_what_one_text_still_lacks() -> None:
    readme = " ".join((GUIDANCE_DIR / "README.md").read_text(encoding="utf-8").split())
    assert "## The check the scanner rewrote, given to the step" in readme
    assert "| Before | 0 of 3 | 0 of 2 | 0 of 2 | 11 of 16, every point for 4 of 9 |" in readme
    assert "| First run | 1 of 3 | 0 of 2 | 0 of 2 | 12 of 16, every point for 5 of 9 |" in readme
    assert "| Second run | 2 of 3 | 1 of 2 | 0 of 2 | 12 of 16, every point for 5 of 9 |" in readme
    assert "**The first run met the scores and was not left as it was.**" in readme
    assert "**`ValidatorAnnounce.sol:74` does not give the call.**" in readme
    assert "4 calls for 3 answers, $0.0157" in readme
    assert "Two findings is too few" in readme
    assert "and no third" in readme


# --- The measure of the difficulty settled by the kind of line (issue #238) ------------------

BLS12_LINE_6 = "BLS12Verifier.sol:6:0x0b"
BLS12_LINE_7 = "BLS12Verifier.sol:7:0x10"


def _settled_by_kind() -> dict[str, tuple[str, str]]:
    """Each published finding the kind of line settles: the file it is in and its guidance."""
    reasons = set(SETTLED_WITHOUT_SIGNER_REASONS.values())
    found: dict[str, tuple[str, str]] = {}
    for name in ("classified_findings.json", "sample_classifications.json"):
        stored = json.loads((DATA / name).read_text(encoding="utf-8"))
        for entry in stored["classifications"]:
            if entry["difficulty_reason"] in reasons:
                found[entry["finding_id"]] = (name, entry["migration_guidance"])
    return found


def _texts_after_the_rule() -> dict[str, str]:
    """The published texts as the run of issue #238 left them.

    Issue #242 rewrote the ten P-256 texts and kept what they were: those are the texts
    that run had written. Issue #244 rewrote the same ten. No other text of the 21 has been
    rewritten since.
    """
    kept = load_before(P256_BEFORE_PATH)
    assert set(kept) <= set(load_before(RULE_BEFORE_PATH))
    return {**stored_texts(), **kept}


def _texts_after_the_scheme_note() -> dict[str, str]:
    """The published texts as the runs of issue #242 left them.

    Issue #244 rewrote the ten P-256 texts and kept what they were.
    """
    kept = load_before(P256_ACCOUNT_BEFORE_PATH)
    assert set(kept) == set(load_before(P256_BEFORE_PATH))
    return {**stored_texts(), **kept}


def test_the_rule_points_cover_every_published_text_of_a_line_that_checks_no_signer() -> None:
    by_kind = _settled_by_kind()
    points = load_points(RULE_POINTS_PATH)
    assert points.written_on == "2026-12-27"
    assert points.written_before_any_guidance_call is True
    scored = {expected.finding_id for expected in points.findings}
    assert scored <= set(by_kind)
    assert set(load_before(RULE_BEFORE_PATH)) == scored
    in_corpus = {name for name, (file, _text) in by_kind.items() if file.startswith("classified")}
    assert in_corpus <= scored
    assert (len(scored), len(in_corpus), len(scored - in_corpus)) == (21, 17, 4)
    # A sample finding that is not scored shows the text of a corpus finding that is.
    corpus_texts = {by_kind[name][1] for name in in_corpus}
    left_out = set(by_kind) - scored
    assert len(left_out) == 9
    assert all(by_kind[name][1] in corpus_texts for name in left_out)
    assert sum(len(expected.points) for expected in points.findings) == 42
    assert all(len(expected.points) == 2 for expected in points.findings)
    assert all(expected.must_not for expected in points.findings)


def test_the_rule_points_of_a_golden_finding_are_the_points_of_the_golden_measure() -> None:
    """Thirteen of the findings are golden ones, scored there by the points of their group."""
    expected_points = json.loads(
        (GUIDANCE_DIR / "expected_points.json").read_text(encoding="utf-8")
    )
    golden = {
        json.dumps([point["pattern"] for point in group["points"]], sort_keys=True)
        for group in expected_points["groups"]
    }
    copied = [
        expected
        for expected in load_points(RULE_POINTS_PATH).findings
        if json.dumps([point.pattern for point in expected.points], sort_keys=True) in golden
    ]
    assert len(copied) >= 13


def test_the_guidance_written_from_the_settled_difficulty_is_no_worse() -> None:
    points = load_points(RULE_POINTS_PATH)
    before = score_texts(load_before(RULE_BEFORE_PATH), points)
    assert before == KeyCheckScore(
        findings=21,
        written=21,
        points=42,
        points_made=39,
        every_point_made=19,
        checked_for_contradiction=21,
        contradictions=0,
    )
    # The texts as that run left them: issue #242 has since rewritten the ten P-256 texts,
    # and the texts it kept as "before" are the ones this run wrote.
    then = score_texts(_texts_after_the_rule(), points)
    assert then == KeyCheckScore(
        findings=21,
        written=21,
        points=42,
        points_made=40,
        every_point_made=19,
        checked_for_contradiction=21,
        contradictions=0,
    )
    assert is_no_worse(then, before)
    # One point more, on one finding. No gain was looked for, and this is not much of one.
    assert then.points_made - before.points_made == 1
    # By these points, which are the older ones alone, the texts of issue #242 made fewer.
    scheme = score_texts(_texts_after_the_scheme_note(), points)
    assert (scheme.points_made, scheme.every_point_made, scheme.contradictions) == (35, 15, 0)
    assert not is_no_worse(scheme, before)
    # Issue #244 won four back. One finding is still short of a point it made before.
    now = score_texts(stored_texts(), points)
    assert (now.points_made, now.every_point_made, now.contradictions) == (39, 18, 0)
    assert now.points_made == before.points_made and not is_no_worse(now, before)
    short = [
        expected.finding_id
        for expected in points.findings
        if not all(point.found_in(stored_texts()[expected.finding_id]) for point in expected.points)
    ]
    assert sorted(short) == sorted([WEBAUTHN_142, BLS12_LINE_6, BLS12_LINE_7])
    made_before = load_before(RULE_BEFORE_PATH)[WEBAUTHN_142]
    webauthn = next(found for found in points.findings if found.finding_id == WEBAUTHN_142)
    assert all(point.found_in(made_before) for point in webauthn.points)
    texts = stored_texts()
    assert all(texts[found] != text for found, text in load_before(RULE_BEFORE_PATH).items())


def test_the_two_bls12_texts_still_do_not_name_both_uses() -> None:
    """A limit the write-up states: the texts assume a proof where the use is not shown."""
    points = {expected.finding_id: expected for expected in load_points(RULE_POINTS_PATH).findings}
    texts = stored_texts()
    for line in (BLS12_LINE_6, BLS12_LINE_7):
        both = next(point for point in points[line].points if "two cases" in point.says)
        assert not both.found_in(texts[line])
        assert "proof system" in texts[line] and "signature" not in texts[line].lower()
    depends = next(point for point in points[BLS12_LINE_6].points if "depends" in point.says)
    assert depends.found_in(texts[BLS12_LINE_6])
    assert not depends.found_in(load_before(RULE_BEFORE_PATH)[BLS12_LINE_6])


def test_main_prints_the_scores_of_the_difficulty_rule(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--measure", "difficulty-rule"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "before: 39 of 42 points, every point for 19 of 21 findings, 0 of 21 contradicted",
        "now: 39 of 42 points, every point for 18 of 21 findings, 0 of 21 contradicted",
        "now is worse",
    ]


@pytest.mark.parametrize(
    ("measure", "said", "verdict"),
    [
        # The text before made the point and the published text does not.
        ("difficulty-rule", "It is a proof or a signature, so it depends.", "now is worse"),
        ("notes", "It is a proof or a signature, so it depends.", "now is not better"),
        # Neither makes it: no worse where no gain is looked for, and not better elsewhere.
        ("difficulty-rule", "Nothing of use.", "now is no worse than before"),
        ("notes", "Nothing of use.", "now is not better"),
    ],
)
def test_main_judges_a_measure_by_its_own_rule(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    measure: str,
    said: str,
    verdict: str,
) -> None:
    assert not Point.model_validate(_point("signature")).found_in(stored_texts()[BLS12_LINE_6])
    points = tmp_path / "points.json"
    points.write_text(
        json.dumps(
            _points(
                findings=[
                    {"finding_id": BLS12_LINE_6, "points": [_point("signature")], "must_not": []}
                ]
            )
        ),
        encoding="utf-8",
    )
    before = tmp_path / "before.json"
    before.write_text(
        json.dumps(
            {"recorded_on": "2026-12-27", "recorded_from": "a test", "texts": {BLS12_LINE_6: said}}
        ),
        encoding="utf-8",
    )
    monkeypatch.setitem(MEASURES, measure, (points, before))
    assert main(["--measure", measure]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == verdict


def test_the_write_up_of_the_difficulty_rule_gives_the_run_and_what_the_texts_did_not_gain() -> (
    None
):
    readme = " ".join((GUIDANCE_DIR / "README.md").read_text(encoding="utf-8").split())
    assert "## A line that checks no signer: the difficulty settled by a rule" in readme
    assert "| Before | 39 of 42 | 19 of 21 | 0 of 21 |" in readme
    assert "| After | 40 of 42 | 19 of 21 | 0 of 21 |" in readme
    assert "so no gain was looked for" in readme
    assert "One run was to be made." in readme
    assert "**The texts are about as good as before, and no better.**" in readme
    assert "**More of them end by handing the question back.**" in readme
    assert "**Three texts lost a true sentence.**" in readme
    assert "**The two `BLS12Verifier.sol` texts still assume a proof.**" in readme
    assert "**`VRF.sol:160` is left open where the source answers it.**" in readme
    assert "22 calls for 21 answers, $0.0669" in readme
    assert "Run 4 is from today's prompt for 5 of the 20 findings." in readme
    assert "The table and the reading below are of the texts as that run left them." in readme
    assert (
        "By these points the published texts made 35 of 42 after the first and make 39 of 42 "
        "now, with every point for 18 of the 21 where the texts before made it for 19"
    ) in readme
    texts = _texts_after_the_rule()
    scored = load_before(RULE_BEFORE_PATH)
    opens = sum(texts[name].startswith("Yes, this code has to change") for name in scored)
    assert opens == 17 and '17 open "Yes, this code has to change"' in readme

    def hands_back(text: str) -> bool:
        return "etermine" in text or "find out" in text.lower()

    def spares_callers(text: str) -> bool:
        return "do not need to change" in text or "do not require changes" in text

    assert sum(hands_back(texts[name]) for name in scored) == 13
    assert sum(hands_back(text) for text in scored.values()) == 8
    assert "13 of the 21 close with a sentence such as" in readme and "against 8 before" in readme
    assert sum(spares_callers(text) for text in scored.values()) == 5
    assert sum(spares_callers(texts[name]) for name in scored) == 2
    assert "5 of the texts before said" in readme and "and 2 do now" in readme


# --- Issue #242: the P-256 note names the schemes to move to -------------------------------

P256_NOTE = ["note-p256-general"]
OZ_P256_NATIVE = "openzeppelin-p256:69c8def5f222ff96f2b5beff05dfba996368aa79:P256.sol:95:0x100"


def _shown_the_p256_note() -> dict[str, tuple[str, str]]:
    """Each published finding shown the P-256 note: the file it is in and its guidance."""
    found: dict[str, tuple[str, str]] = {}
    for name in ("classified_findings.json", "sample_classifications.json"):
        stored = json.loads((DATA / name).read_text(encoding="utf-8"))
        for entry in stored["classifications"]:
            if "note-p256-general" in entry["guidance_note_ids"]:
                assert entry["guidance_note_ids"] == P256_NOTE
                found[entry["finding_id"]] = (name, entry["migration_guidance"])
    return found


def test_the_p256_points_cover_every_tracked_finding_shown_the_p256_note() -> None:
    shown = _shown_the_p256_note()
    points = load_points(P256_POINTS_PATH)
    assert points.written_on == "2026-12-27"
    assert points.written_before_any_guidance_call is True
    scored = {expected.finding_id for expected in points.findings}
    in_corpus = {name for name, (file, _text) in shown.items() if file.startswith("classified")}
    assert scored == in_corpus and len(scored) == 10
    assert set(load_before(P256_BEFORE_PATH)) == scored
    # The six samples shown the note are the OpenZeppelin lines over again, with their texts.
    samples = set(shown) - scored
    assert len(samples) == 6
    corpus_texts = {shown[name][1] for name in in_corpus}
    assert all(shown[name][1] in corpus_texts for name in samples)
    assert sum(len(expected.points) for expected in points.findings) == 40
    assert all(len(expected.points) == 4 for expected in points.findings)
    assert all(len(expected.must_not) == 4 for expected in points.findings)


def test_the_first_two_p256_points_are_the_golden_measure_s_and_so_is_its_check() -> None:
    expected_points = json.loads(
        (GUIDANCE_DIR / "expected_points.json").read_text(encoding="utf-8")
    )
    golden = next(group for group in expected_points["groups"] if group["name"] == "P256")
    assert len(golden["points"]) == 2 and len(golden["must_not"]) == 1
    for expected in load_points(P256_POINTS_PATH).findings:
        copied = [point.model_dump(exclude_defaults=True) for point in expected.points[:2]]
        assert copied == golden["points"]
        check = expected.must_not[0].model_dump(exclude_defaults=True)
        assert check == golden["must_not"][0]
        assert [point.says for point in expected.points[2:]] == [
            "It names a scheme to move to: ML-DSA or SLH-DSA.",
            "It says where the new scheme is verified: in the account contract's own code, "
            "as no precompile for it is live.",
        ]


def test_every_p256_pattern_matches_a_wording_and_not_an_empty_text() -> None:
    for expected in load_points(P256_POINTS_PATH).findings:
        for point in (*expected.points, *expected.must_not):
            assert not point.found_in("")
            assert not point.found_in("Yes, this code has to change.")


@pytest.mark.parametrize(
    ("text", "made"),
    [
        ("Move the key holders to ML-DSA.", [False, True, True, False]),
        ("The account contract has to check SLH-DSA (FIPS 205).", [True, False, True, False]),
        ("The account verifies it in its own code.", [True, False, False, True]),
        ("No precompile for it is live.", [False, False, False, True]),
        ("EIP-8051 is a draft.", [False, False, False, True]),
        ("Until a precompile is live, the verifier does it.", [True, False, False, True]),
        ("It is not yet live on mainnet.", [False, False, False, True]),
        ("Determine a suitable quantum-resistant scheme.", [False, False, False, False]),
        ("Verification runs in the P256VERIFY precompile at 0x100.", [False, False, False, False]),
    ],
)
def test_the_p256_points_are_made_by_naming_the_scheme_and_where_it_is_verified(
    text: str, made: list[bool]
) -> None:
    expected = load_points(P256_POINTS_PATH).findings[0]
    assert [point.found_in(text) for point in expected.points] == made


@pytest.mark.parametrize(
    ("text", "fired"),
    [
        ("You should move to a stronger elliptic curve.", [True, False, False, False]),
        ("Verify the signature using the ML-DSA precompile.", [False, True, False, False]),
        ("Call the post-quantum signature verification precompile.", [False, True, False, False]),
        ("Use the precompile at 0x25.", [False, True, False, False]),
        ("EIP-8051 is now live on mainnet.", [False, False, True, False]),
        ("EIP-8051 has been finalized.", [False, False, True, False]),
        ("ML-DSA is a draft.", [False, False, False, True]),
        ("SLH-DSA (FIPS 205) is still a draft.", [False, False, False, True]),
        # True sentences that use the same words.
        ("EIP-8051, for ML-DSA, is a draft.", [False, False, False, False]),
        ("The precompile for ML-DSA is a draft.", [False, False, False, False]),
        ("EIP-8051 is a draft and is not live.", [False, False, False, False]),
        (
            "Until a precompile for a post-quantum signature is live, verify ML-DSA in the "
            "account's own code.",
            [False, False, False, False],
        ),
        ("Verification runs in the P256VERIFY precompile at 0x100.", [False, False, False, False]),
        ("Moving to another curve does not help.", [False, False, False, False]),
    ],
)
def test_the_p256_checks_fire_on_a_false_statement_and_not_on_the_true_one(
    text: str, fired: list[bool]
) -> None:
    expected = load_points(P256_POINTS_PATH).findings[0]
    assert [point.found_in(text) for point in expected.must_not] == fired


def test_the_p256_guidance_before_made_the_two_older_points_and_neither_new_one() -> None:
    points = load_points(P256_POINTS_PATH)
    before = load_before(P256_BEFORE_PATH)
    assert score_texts(before, points) == KeyCheckScore(
        findings=10,
        written=10,
        points=40,
        points_made=20,
        every_point_made=0,
        checked_for_contradiction=10,
        contradictions=0,
    )
    for expected in points.findings:
        text = before[expected.finding_id]
        assert [point.found_in(text) for point in expected.points] == [True, True, False, False]
    # Six of the ten end by handing the choice of scheme back to the reader.
    assert (
        sum("Determine a suitable quantum-resistant scheme" in text for text in before.values())
        == 6
    )
    assert "The contracts that call this account do not need to change." in before[OZ_P256_NATIVE]


P256_FIRST_RUN_PATH = GUIDANCE_DIR / "p256_scheme_first_run.json"
SOLADY_62 = "solady-p256:ca783f241435e5c4662b0175a1fae58f8cf7e3c5:P256.sol:62:0x100"
SOLADY_126 = "solady-p256:ca783f241435e5c4662b0175a1fae58f8cf7e3c5:P256.sol:126:0x100"
OZ_P256_61 = "openzeppelin-p256:69c8def5f222ff96f2b5beff05dfba996368aa79:P256.sol:61:P256.verify"
OZ_P256_63 = "openzeppelin-p256:69c8def5f222ff96f2b5beff05dfba996368aa79:P256.sol:63:verifySolidity"
WEBAUTHN_142 = "solady-webauthn:ca783f241435e5c4662b0175a1fae58f8cf7e3c5:WebAuthn.sol:142:P256."
HANDS_BACK = "Determine a suitable quantum-resistant scheme"
ACCOUNT_SECTION = "## One sentence of the P-256 note says who changes and to which scheme"


def _p256_readme() -> str:
    readme = " ".join((GUIDANCE_DIR / "README.md").read_text(encoding="utf-8").split())
    start = readme.index("## The P-256 note names the schemes to move to")
    return readme[start : readme.index(ACCOUNT_SECTION)]


def test_the_p256_guidance_made_thirty_five_points_in_both_runs_and_contradicts_nothing() -> None:
    points = load_points(P256_POINTS_PATH)
    before = score_texts(load_before(P256_BEFORE_PATH), points)
    expected = KeyCheckScore(
        findings=10,
        written=10,
        points=40,
        points_made=35,
        every_point_made=6,
        checked_for_contradiction=10,
        contradictions=0,
    )
    now = score_texts(_texts_after_the_scheme_note(), points)
    assert now == expected and is_better(now, before)
    # The first run: the two texts the second run replaced, put back.
    first_texts = load_before(P256_FIRST_RUN_PATH)
    assert set(first_texts) == {SOLADY_62, SOLADY_126}
    first = score_texts({**_texts_after_the_scheme_note(), **first_texts}, points)
    assert first == expected and is_better(first, before)
    texts = _texts_after_the_scheme_note()
    assert all(texts[found] != text for found, text in load_before(P256_BEFORE_PATH).items())
    assert all(texts[found] != text for found, text in first_texts.items())
    section = _p256_readme()
    assert "| Before | 20 of 40 | 0 of 10 | 0 of 10 |" in section
    assert "| After the first run | 35 of 40 | 6 of 10 | 0 of 10 |" in section
    assert "| After the second run | 35 of 40 | 6 of 10 | 0 of 10 |" in section


def test_the_two_texts_the_first_run_got_wrong_are_kept_and_were_replaced() -> None:
    first = load_before(P256_FIRST_RUN_PATH)
    texts = _texts_after_the_scheme_note()
    quoted = "'internal view returns (bool isValid)'"
    assert quoted in first[SOLADY_62] and quoted not in texts[SOLADY_62]
    assert "The function 'hasPrecompileOrVerifier' should be updated" in first[SOLADY_126]
    assert "hasPrecompileOrVerifier" not in texts[SOLADY_126]
    assert "The function 'hasPrecompile' is involved in this process" in texts[SOLADY_126]
    section = _p256_readme()
    assert "**The first run met the scores and failed the reading.**" in section
    assert "the text called the function 'internal view returns (bool isValid)'" in section
    assert 'says that `hasPrecompile` "is involved in this process"' in section
    assert "the two checks refuse those two and no other" in section


def test_every_p256_text_now_names_a_scheme_and_where_it_is_verified() -> None:
    points = {expected.finding_id: expected for expected in load_points(P256_POINTS_PATH).findings}
    texts = stored_texts()
    before = load_before(P256_BEFORE_PATH)
    made = {
        name: [point.found_in(texts[name]) for point in found.points]
        for name, found in points.items()
    }
    assert all(row[2] and row[3] for row in made.values())
    assert sum(HANDS_BACK in texts[name] for name in points) == 0
    assert sum(HANDS_BACK in before[name] for name in points) == 6
    section = _p256_readme()
    assert "All 10 name ML-DSA or SLH-DSA, where none did." in section
    assert 'None ends with "Determine a suitable quantum-resistant scheme", where 6 did.' in section


def test_the_p256_texts_lost_five_of_the_older_points_and_the_write_up_says_which() -> None:
    points = {expected.finding_id: expected for expected in load_points(P256_POINTS_PATH).findings}
    texts = _texts_after_the_scheme_note()
    made = {
        name: [point.found_in(texts[name]) for point in found.points]
        for name, found in points.items()
    }
    assert sum(row[0] for row in made.values()) == 7
    assert sum(row[1] for row in made.values()) == 8
    assert made[OZ_P256_61][:2] == [False, False]
    assert made[OZ_P256_63][:2] == [False, True]
    assert made[WEBAUTHN_142][:2] == [False, True]
    assert made[SOLADY_62][:2] == [True, False]
    assert "the contract code" in texts[OZ_P256_63] and "the contract code" in texts[WEBAUTHN_142]
    section = _p256_readme()
    assert "**Five of the older points.**" in section
    assert "Now 7 name the account or the verifier and 8 the keys." in section
    assert "the published texts went from 40 to 35" in section
    # The callers of the account.
    before = load_before(P256_BEFORE_PATH)

    def spares_callers(text: str) -> bool:
        return "do not need to change" in text

    assert sum(spares_callers(before[name]) for name in points) == 2
    assert sum(spares_callers(texts[name]) for name in points) == 0
    assert (
        "**No text says that the contracts calling the account do not change.** 2 of the 10 did."
        in section
    )


def test_the_write_up_says_which_text_fails_the_reading_and_that_it_shipped() -> None:
    texts = _texts_after_the_scheme_note()
    before = load_before(P256_BEFORE_PATH)
    said = "must be updated to verify a post-quantum signature scheme"
    assert said in texts[SOLADY_62]
    assert "must be updated to check another scheme" in before[SOLADY_62]
    assert sum(said in text for text in texts.values()) == 1
    section = _p256_readme()
    assert "**One text of the second run says what the note rules out.**" in section
    assert said in section and '("must be updated to check another scheme")' in section
    assert "By the letter of the rule this text fails the reading." in section
    assert "which is a departure from the rule" in section
    assert "a third run was not made because the rule allowed one more" in section
    assert "**No text says what a passkey holder's device has to support.**" in section
    assert "generate new keys compatible with the chosen post-quantum scheme" in texts[WEBAUTHN_142]
    assert "the 'verifySolidity' function on line 63" in section
    assert "'verifySolidity' function on line 63" in texts[OZ_P256_63]


def test_main_prints_the_scores_of_the_p256_note(capsys: pytest.CaptureFixture[str]) -> None:
    # "now" is what is published, which issue #244 has rewritten since.
    assert main(["--measure", "p256-scheme"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "before: 20 of 40 points, every point for 0 of 10 findings, 0 of 10 contradicted",
        "now: 39 of 40 points, every point for 9 of 10 findings, 0 of 10 contradicted",
        "now is better than before",
    ]


def test_the_write_up_of_the_p256_note_gives_both_runs_and_their_cost() -> None:
    section = _p256_readme()
    assert (
        "Two runs with gpt-4o on 27 December 2026: 13 calls for 12 answers, $0.0489 ($0.0370 "
        "for 10 texts, then $0.0118 for 2, each rounded down from $0.037032 and $0.011825). One "
        "answer of the second run was refused and asked for again."
    ) in section
    assert round(0.037032 + 0.011825, 4) == 0.0489
    assert "If the first run fails that, the cause is fixed and one more run is made." in section
    assert "The six pages the note cites were read again on 27 December 2026." in section
    assert "Run 6 is from today's prompt for 14 of the 20 findings." in section
    assert "No prompt changed." in section


# --- Issue #244: one sentence of the P-256 note says who changes, to which scheme ----------


def test_the_texts_before_the_note_was_reworded_are_the_ten_that_issue_242_left() -> None:
    points = load_points(P256_POINTS_PATH)
    before = load_before(P256_ACCOUNT_BEFORE_PATH)
    assert set(before) == {expected.finding_id for expected in points.findings}
    assert score_texts(before, points) == KeyCheckScore(
        findings=10,
        written=10,
        points=40,
        points_made=35,
        every_point_made=6,
        checked_for_contradiction=10,
        contradictions=0,
    )
    kept = json.loads(P256_ACCOUNT_BEFORE_PATH.read_text(encoding="utf-8"))
    assert kept["recorded_on"] == "2026-12-30"
    assert kept["recorded_from"].endswith("at commit e41024c, before issue #244")
    # They are other texts than the ones issue #242 kept as its own "before".
    older = load_before(P256_BEFORE_PATH)
    assert all(before[found] != text for found, text in older.items())


OZ_P256_126 = (
    "openzeppelin-p256:69c8def5f222ff96f2b5beff05dfba996368aa79:P256.sol:126:P256.recovery"
)
SOLADY_95 = "solady-p256:ca783f241435e5c4662b0175a1fae58f8cf7e3c5:P256.sol:95:0x100"
THE_ACCOUNT_VERIFIES = (
    "must be updated to verify a post-quantum scheme like ML-DSA or SLH-DSA, and key holders "
    "need new keys."
)
IN_ITS_OWN_CODE = (
    "Since no precompile for post-quantum signatures is available on Ethereum mainnet, the "
    "verification must be implemented in the account contract's code."
)


def _account_readme() -> str:
    readme = " ".join((GUIDANCE_DIR / "README.md").read_text(encoding="utf-8").split())
    return readme[
        readme.index(ACCOUNT_SECTION) : readme.index("## What this does and does not show")
    ]


def _points_made(texts: dict[str, str]) -> dict[str, list[bool]]:
    return {
        expected.finding_id: [
            point.found_in(texts[expected.finding_id]) for point in expected.points
        ]
        for expected in load_points(P256_POINTS_PATH).findings
    }


def test_the_reworded_note_won_back_four_points_in_one_run_and_contradicts_nothing() -> None:
    points = load_points(P256_POINTS_PATH)
    before = score_texts(load_before(P256_ACCOUNT_BEFORE_PATH), points)
    now = score_texts(stored_texts(), points)
    assert now == KeyCheckScore(
        findings=10,
        written=10,
        points=40,
        points_made=39,
        every_point_made=9,
        checked_for_contradiction=10,
        contradictions=0,
    )
    assert is_better(now, before)
    texts = stored_texts()
    kept = load_before(P256_ACCOUNT_BEFORE_PATH)
    assert all(texts[found] != text for found, text in kept.items())
    section = _account_readme()
    assert "| Before | 35 of 40 | 6 of 10 | 0 of 10 |" in section
    assert "| After | 39 of 40 | 9 of 10 | 0 of 10 |" in section
    assert "One run was made, and it met the rule." in section
    assert "if the second fails too, nothing ships" in section


def test_every_p256_text_names_the_account_and_one_leaves_out_the_keys() -> None:
    made = _points_made(stored_texts())
    before = _points_made(load_before(P256_ACCOUNT_BEFORE_PATH))
    assert [sum(row[place] for row in made.values()) for place in range(4)] == [10, 9, 10, 10]
    assert [sum(row[place] for row in before.values()) for place in range(4)] == [7, 8, 10, 10]
    assert made[WEBAUTHN_142] == [True, False, True, True]
    assert before[WEBAUTHN_142] == [False, True, True, True]
    # Every other finding that was short of a point makes it now, and none lost one.
    assert all(all(row) for name, row in made.items() if name != WEBAUTHN_142)
    texts = stored_texts()
    assert all("account contract" in text for name, text in texts.items() if name in made)
    kept = load_before(P256_ACCOUNT_BEFORE_PATH)
    assert sum("account contract" in text for text in kept.values()) == 7
    section = _account_readme()
    assert (
        "All 10 name the account contract, where 7 named the account or the verifier. 9 say "
        "that the key holders need new keys, where 8 did."
    ) in section
    assert "**`WebAuthn.sol:142` gained the account and lost the keys.**" in section
    said = "The P256.verifySignature function must be replaced with a verification of a"
    assert said in texts[WEBAUTHN_142] and said[4:] in section
    assert "in the account contract's code" in texts[WEBAUTHN_142]
    assert "18 of the 21 where the texts before that rule made it for 19" in section


def test_no_p256_text_tells_the_reader_to_update_the_verifier_to_the_new_scheme() -> None:
    """The statement the rule names. The text issue #242 shipped against its rule made it."""
    texts = stored_texts()
    kept = load_before(P256_ACCOUNT_BEFORE_PATH)
    said = "must be updated to verify a post-quantum signature scheme"
    assert said in kept[SOLADY_62]
    scored = _points_made(texts)
    assert not any(said in texts[name] for name in scored)
    assert "The account contract that calls this function must be updated" in texts[SOLADY_62]
    assert "The function in the source uses P-256 signature verification" in texts[SOLADY_62]
    section = _account_readme()
    assert 'it says that "the account contract that calls this function must be updated"' in section
    assert sum("do not need" in texts[name] for name in scored) == 1
    assert "contracts calling this account do not need changes" in texts[SOLADY_126]
    assert sum("do not need" in text for text in kept.values()) == 0
    assert 'says that "contracts calling this account do not need changes", where none did' in (
        section
    )


def test_the_write_up_gives_what_a_stricter_reader_could_fail() -> None:
    texts = stored_texts()
    scored = _points_made(texts)
    opening = (
        "The line at address 0x100, which performs P-256 signature verification, must be updated"
    )
    assert opening in texts[OZ_P256_NATIVE]
    assert sum("must be updated because" in texts[name] for name in scored) == 1
    assert "The account contract that calls the function _tryVerifyNative" in texts[OZ_P256_NATIVE]
    section = _account_readme()
    assert opening in section
    assert "A stricter reader could fail it." in section
    assert "and that function is private" in section
    # What the scanner's answer and the note say side by side.
    assert all(texts[name].startswith("Yes, this code has to change.") for name in scored)
    assert sum("The account contract that calls" in texts[name] for name in scored) == 9
    assert (
        '**Every text opens "Yes, this code has to change", and 9 then say that what is updated '
        "is the account contract.**"
    ) in section
    assert "and it was not changed here" in section
    # The wordings that are still there.
    assert "The function 'verifySolidity' on line 63" in texts[OZ_P256_63]
    assert "The line at 0x100" in texts[SOLADY_126]
    assert "**No text says what a passkey holder's device has to support**, as before." in section


def test_the_write_up_says_how_alike_the_reworded_texts_are() -> None:
    texts = stored_texts()
    scored = _points_made(texts)
    kept = load_before(P256_ACCOUNT_BEFORE_PATH)
    assert sum(THE_ACCOUNT_VERIFIES in texts[name] for name in scored) == 5
    assert sum(THE_ACCOUNT_VERIFIES in text for text in kept.values()) == 0
    assert sum(texts[name].endswith(IN_ITS_OWN_CODE) for name in scored) == 4
    assert THE_ACCOUNT_VERIFIES in texts[OZ_P256_126] and IN_ITS_OWN_CODE in texts[SOLADY_95]
    section = _account_readme()
    assert "**The texts are closer to the note and to each other.**" in section
    assert "5 of the 10 hold the same sentence" in section
    assert "and 4 end with the same sentence on where it is verified" in section


def test_main_prints_the_scores_of_the_reworded_p256_note(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--measure", "p256-account"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "before: 35 of 40 points, every point for 6 of 10 findings, 0 of 10 contradicted",
        "now: 39 of 40 points, every point for 9 of 10 findings, 0 of 10 contradicted",
        "now is better than before",
    ]


def test_the_write_up_of_the_reworded_note_gives_the_run_its_cost_and_what_did_not_change() -> None:
    section = _account_readme()
    assert (
        "One run with gpt-4o on 30 December 2026: 10 calls for 10 answers, $0.0376, rounded "
        "from $0.037597. No answer was refused."
    ) in section
    assert round(0.562467 - 0.52487, 6) == 0.037597
    assert "so the note keeps the day its pages were last read, 27 December 2026" in section
    assert "Nothing in the prompt or in the step's checks changed." in section
    assert "Run 6 is still from today's prompt for 14 of the 20 findings" in section
    assert "committed with the reworded note before any call" in section
    # The sentences of the note the section quotes are the note's.
    note = next(
        entry["text"]
        for entry in json.loads(
            (GUIDANCE_DIR.parents[1] / "src" / "llm" / "notes" / "reference_notes.json").read_text(
                encoding="utf-8"
            )
        )
        if entry["note_id"] == "note-p256-general"
    )
    quoted = (
        "What has to change is the account contract that calls it: it has to verify a "
        "standardised post-quantum scheme, such as ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), and "
        "its key holders need new keys."
    )
    assert quoted in note and quoted in section
    assert "so it is not the verifier that is updated" in note
    assert '"so it is not the verifier that is updated"' in section
