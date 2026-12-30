"""Score stored guidance for key-only checks against points written beforehand.

The scanner says, for a key-only check, whether the code names the signer it expects
and how the signature reaches the function (``scanner.key_check``). Guidance for such a
finding should use that: ask the signer the code names, say that a call first has to
say who signed where the code names none, and say that the function has to take a
longer signature only where it cannot already.

``evals/guidance/key_check_points.json`` holds, for each published finding the scanner
read something about, the points good guidance makes and the statements that would
contradict the scanner. Each is a regular expression, matched without regard to case.
They were written before any call that used the scanner's note.
``evals/guidance/key_check_before.json`` keeps the guidance those findings had then.

Print both scores. No call is made:

    python evals/key_check_guidance.py

The same scoring serves a later change that rewrote stored guidance (``MEASURES``). Issue
#234 changed four reference notes: ``note_fix_points.json`` and ``note_fix_before.json``
hold the points and the texts for the findings shown those notes, written before any
call that was shown the changed notes:

    python evals/key_check_guidance.py --measure notes

Issue #236 put the check the scanner rewrote (``key_check_call``) into the prompt of the
findings that have one. ``key_call_points.json`` and ``key_call_before.json`` are for those:

    python evals/key_check_guidance.py --measure key-call

Issue #238 settled the difficulty of a line that checks no signer by the kind of line, and
the prompt of such a finding now states it. ``difficulty_rule_points.json`` holds the
points for those findings. For the kinds the golden set covers they are the points of
``expected_points.json``, copied without change:

    python evals/key_check_guidance.py --measure difficulty-rule

That change was to the label, so its rule is ``is_no_worse`` and not ``is_better``.

Issue #242 had the P-256 note name the standardised schemes and say where the new scheme
is verified. ``p256_scheme_points.json`` holds the points for the published P-256 findings:
the two of ``expected_points.json``, copied without change, and two for what the note gained:

    python evals/key_check_guidance.py --measure p256-scheme

Issue #244 reworded that note so that one sentence says who changes, to which scheme and
with new keys. The points are the same file. ``p256_account_before.json`` holds the texts
issue #242 left, which that rewording was to improve on:

    python evals/key_check_guidance.py --measure p256-account

What the measure is: a keyword check, as ``evals/guidance_quality.py`` is. It shows
whether a text states a point in a wording that was foreseen. It cannot tell a true
sentence from a false one that uses the same words, so the texts were also read.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, field_validator, model_validator  # noqa: E402

from evals.guidance_quality import MAX_POINTS, Point  # noqa: E402
from llm.guidance import MAX_GUIDANCE_CHARS  # noqa: E402
from schemas.audit_schema import StrictAuditModel  # noqa: E402

GUIDANCE_DIR = ROOT / "evals" / "guidance"
POINTS_PATH = GUIDANCE_DIR / "key_check_points.json"
BEFORE_PATH = GUIDANCE_DIR / "key_check_before.json"
NOTE_POINTS_PATH = GUIDANCE_DIR / "note_fix_points.json"
NOTE_BEFORE_PATH = GUIDANCE_DIR / "note_fix_before.json"
CALL_POINTS_PATH = GUIDANCE_DIR / "key_call_points.json"
CALL_BEFORE_PATH = GUIDANCE_DIR / "key_call_before.json"
RULE_POINTS_PATH = GUIDANCE_DIR / "difficulty_rule_points.json"
RULE_BEFORE_PATH = GUIDANCE_DIR / "difficulty_rule_before.json"
P256_POINTS_PATH = GUIDANCE_DIR / "p256_scheme_points.json"
P256_BEFORE_PATH = GUIDANCE_DIR / "p256_scheme_before.json"
P256_ACCOUNT_BEFORE_PATH = GUIDANCE_DIR / "p256_account_before.json"
MEASURES: dict[str, tuple[Path, Path]] = {
    "key-check": (POINTS_PATH, BEFORE_PATH),
    "notes": (NOTE_POINTS_PATH, NOTE_BEFORE_PATH),
    "key-call": (CALL_POINTS_PATH, CALL_BEFORE_PATH),
    "difficulty-rule": (RULE_POINTS_PATH, RULE_BEFORE_PATH),
    "p256-scheme": (P256_POINTS_PATH, P256_BEFORE_PATH),
    "p256-account": (P256_POINTS_PATH, P256_ACCOUNT_BEFORE_PATH),
}
"""Each measure: the points written before a run, and the texts as they were before it."""
DEFAULT_MEASURE = "key-check"
# The measures of a change that was not made to improve the guidance.
NO_GAIN_LOOKED_FOR = frozenset({"difficulty-rule"})
STORED_PATHS = (
    ROOT / "website" / "data" / "classified_findings.json",
    ROOT / "website" / "data" / "sample_classifications.json",
)
MAX_KEY_CHECK_FINDINGS = 60
MAX_FINDING_ID_CHARS = 300
MAX_RECORDED_FROM_CHARS = 300


class KeyCheckGuidanceError(Exception):
    """Raised when the points or the stored texts cannot be used as asked."""


def _iso_date(value: str) -> str:
    if date.fromisoformat(value).isoformat() != value:
        raise ValueError("a date is written YYYY-MM-DD")
    return value


class ExpectedOfFinding(StrictAuditModel):
    """The points guidance for one finding makes, and what it must not say."""

    finding_id: str = Field(..., min_length=1, max_length=MAX_FINDING_ID_CHARS)
    points: list[Point] = Field(..., min_length=1, max_length=MAX_POINTS)
    must_not: list[Point] = Field(default_factory=list, max_length=MAX_POINTS)


class KeyCheckPoints(StrictAuditModel):
    """The points for every published finding the scanner read a key check for."""

    written_on: str
    written_before_any_guidance_call: bool
    findings: list[ExpectedOfFinding] = Field(..., min_length=1, max_length=MAX_KEY_CHECK_FINDINGS)

    _written_on_is_a_date = field_validator("written_on")(_iso_date)

    @model_validator(mode="after")
    def _each_finding_is_listed_once(self) -> KeyCheckPoints:
        ids = [finding.finding_id for finding in self.findings]
        if len(set(ids)) != len(ids):
            raise ValueError("a finding is listed twice")
        return self


class TextsBefore(StrictAuditModel):
    """The guidance the findings had before the scanner's note was in the prompt."""

    recorded_on: str
    recorded_from: str = Field(..., min_length=1, max_length=MAX_RECORDED_FROM_CHARS)
    texts: dict[str, str] = Field(..., min_length=1, max_length=MAX_KEY_CHECK_FINDINGS)

    _recorded_on_is_a_date = field_validator("recorded_on")(_iso_date)

    @field_validator("texts")
    @classmethod
    def _texts_are_guidance(cls, value: dict[str, str]) -> dict[str, str]:
        for finding_id, text in value.items():
            if not 0 < len(finding_id) <= MAX_FINDING_ID_CHARS:
                raise ValueError("a finding id is empty or too long")
            if not 0 < len(text) <= MAX_GUIDANCE_CHARS:
                raise ValueError("a text is empty or longer than guidance can be")
        return value


@dataclass(frozen=True)
class KeyCheckScore:
    """How one text per finding did against the points."""

    findings: int
    written: int
    points: int
    points_made: int
    every_point_made: int
    checked_for_contradiction: int
    contradictions: int


def load_points(path: Path = POINTS_PATH) -> KeyCheckPoints:
    """Load the expected points."""
    return KeyCheckPoints.model_validate_json(path.read_text(encoding="utf-8"))


def load_before(path: Path = BEFORE_PATH) -> dict[str, str]:
    """Load the guidance the findings had before, by finding id."""
    return TextsBefore.model_validate_json(path.read_text(encoding="utf-8")).texts


def stored_texts(paths: tuple[Path, ...] = STORED_PATHS) -> dict[str, str]:
    """Return the published guidance of every stored classification, by finding id.

    Raises:
        KeyCheckGuidanceError: A file does not hold a list of classifications, or two
            classifications share a finding id.
    """
    texts: dict[str, str] = {}
    for path in paths:
        stored = json.loads(path.read_text(encoding="utf-8"))
        entries = stored.get("classifications") if isinstance(stored, dict) else None
        if not isinstance(entries, list):
            raise KeyCheckGuidanceError(f"{path.name} holds no list of classifications")
        for entry in entries:
            finding_id = entry.get("finding_id") if isinstance(entry, dict) else None
            text = entry.get("migration_guidance") if isinstance(entry, dict) else None
            if not isinstance(finding_id, str) or not isinstance(text, str):
                raise KeyCheckGuidanceError(f"{path.name} holds an entry without its text")
            if finding_id in texts:
                raise KeyCheckGuidanceError(f"{finding_id} is stored twice")
            texts[finding_id] = text
    return texts


def score_texts(texts: Mapping[str, str], points: KeyCheckPoints) -> KeyCheckScore:
    """Score one text per finding. A finding with no text makes no point.

    Texts for findings that have no points are not scored.
    """
    made = every = contradictions = total = checked = written = 0
    for expected in points.findings:
        text = texts.get(expected.finding_id, "")
        hits = sum(point.found_in(text) for point in expected.points) if text else 0
        written += bool(text)
        total += len(expected.points)
        made += hits
        every += hits == len(expected.points)
        checked += bool(expected.must_not)
        contradictions += bool(text) and any(point.found_in(text) for point in expected.must_not)
    return KeyCheckScore(
        findings=len(points.findings),
        written=written,
        points=total,
        points_made=made,
        every_point_made=every,
        checked_for_contradiction=checked,
        contradictions=contradictions,
    )


def is_better(new: KeyCheckScore, old: KeyCheckScore) -> bool:
    """Whether new guidance may replace old: more points, no finding left, nothing contradicted."""
    return (
        new.written == new.findings
        and new.points_made > old.points_made
        and new.every_point_made >= old.every_point_made
        and new.contradictions == 0
    )


def is_no_worse(new: KeyCheckScore, old: KeyCheckScore) -> bool:
    """Whether new guidance may replace old where no gain is looked for.

    Every finding is written for, no fewer points are made, every point is made for no
    fewer findings, and nothing is contradicted.
    """
    return (
        new.written == new.findings
        and new.points_made >= old.points_made
        and new.every_point_made >= old.every_point_made
        and new.contradictions == 0
    )


def format_score(name: str, score: KeyCheckScore) -> str:
    """Return one line for a score."""
    return (
        f"{name}: {score.points_made} of {score.points} points, every point for "
        f"{score.every_point_made} of {score.findings} findings, "
        f"{score.contradictions} of {score.checked_for_contradiction} contradicted"
    )


def main(argv: list[str] | None = None) -> int:
    """Print the score of the guidance before and of the guidance published now."""
    parser = argparse.ArgumentParser(
        description="Score stored guidance against points written before it was rewritten."
    )
    parser.add_argument(
        "--measure",
        choices=sorted(MEASURES),
        default=DEFAULT_MEASURE,
        help="Which points and earlier texts to score by",
    )
    args = parser.parse_args([] if argv is None else argv)
    points_path, before_path = MEASURES[args.measure]
    points = load_points(points_path)
    before = score_texts(load_before(before_path), points)
    now = score_texts(stored_texts(), points)
    print(format_score("before", before))
    print(format_score("now", now))
    if args.measure in NO_GAIN_LOOKED_FOR:
        print("now is no worse than before" if is_no_worse(now, before) else "now is worse")
    else:
        print("now is better than before" if is_better(now, before) else "now is not better")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
