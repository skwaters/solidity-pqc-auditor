"""The site says which model wrote each stored guidance text, and shows it as text only."""

from __future__ import annotations

import json
import re
from pathlib import Path

from evals.classification_accuracy import THIRD_RUN_PATH, load_run
from evals.guidance_quality import (
    FOURTH_RUN_PATH,
    SIXTH_RUN_PATH,
    STORED_RUNS,
    classifier_guidance,
    load_guidance_run,
    load_points,
    score_texts,
    step_guidance,
)

from llm.reference_notes import load_reference_notes

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
UNSAFE_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")


def _function(script: str, name: str) -> str:
    start = script.index(f"function {name}(")
    end = script.index("\n}\n", start)
    return script[start : end + 3]


def _auditor() -> str:
    return (WEBSITE / "auditor.js").read_text(encoding="utf-8")


def _findings() -> str:
    return (WEBSITE / "index.js").read_text(encoding="utf-8")


def _stored(name: str) -> dict[str, object]:
    return json.loads((WEBSITE / "data" / name).read_text(encoding="utf-8"))


# --- The Auditor page --------------------------------------------------------------------


def test_auditor_names_the_guidance_model_only_when_it_is_another_plain_model_name() -> None:
    script = _auditor()
    assert 'const GUIDANCE_BY = "; guidance by ";' in script
    body = " ".join(_function(script, "guidanceBy").split())
    assert "const name = answer.guidance_model;" in body
    assert 'if (typeof name !== "string" || !MODEL_NAME_PATTERN.test(name)) return "";' in body
    assert 'return name === answer.model ? "" : GUIDANCE_BY + name;' in body
    assert script.count("guidance_model") == 1
    # It is called only after the classifying model's own name passed the same pattern.
    answered = " ".join(_function(script, "answeredBy").split())
    assert answered.index("!MODEL_NAME_PATTERN.test(answer.model)") < answered.index(
        "guidanceBy(answer)"
    )


def test_auditor_shows_the_names_as_text() -> None:
    script = _auditor()
    assert 'querySelector("#d-model").textContent = answeredBy(answer);' in script
    for sink in UNSAFE_SINKS:
        assert sink not in script


def test_the_published_sample_answers_have_names_the_auditor_page_accepts() -> None:
    answers = _stored("sample_classifications.json")["classifications"]
    assert isinstance(answers, list) and len(answers) == 23
    for answer in answers:
        assert MODEL_NAME.fullmatch(answer["model"])
        assert MODEL_NAME.fullmatch(answer["guidance_model"])
    # Some lines were classified by the smaller model, so the page names both for them.
    assert {(answer["model"], answer["guidance_model"]) for answer in answers} == {
        ("gpt-4o", "gpt-4o"),
        ("gpt-4o-mini", "gpt-4o"),
    }
    assert MODEL_NAME.fullmatch("<b>gpt</b>") is None
    assert MODEL_NAME.fullmatch("gpt-4o; DROP") is None


# --- The Findings page -------------------------------------------------------------------


def test_findings_page_has_one_row_for_who_wrote_the_guidance() -> None:
    page = (WEBSITE / "findings.html").read_text(encoding="utf-8")
    assert page.count('id="i-guidance-model"') == 1
    assert (
        '<dt>Classified by</dt>\n            <dd id="i-model"></dd>\n'
        '            <dt>Guidance by</dt>\n            <dd id="i-guidance-model"></dd>' in page
    )


def test_findings_script_names_the_guidance_model_only_for_a_plain_model_name() -> None:
    script = _findings()
    assert "const MODEL_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;" in script
    body = " ".join(_function(script, "guidanceBy").split())
    assert 'const name = answer ? answer.guidance_model : "";' in body
    assert 'return typeof name === "string" && MODEL_NAME_PATTERN.test(name) ? name : "";' in body
    show = _function(script, "showClassification")
    assert 'setText("#i-guidance-model", guidanceBy(answer));' in show
    assert script.count("guidance_model") == 1


def test_findings_note_says_who_wrote_the_guidance_and_from_what() -> None:
    script = _findings()
    assert r"const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;" in script
    body = " ".join(_function(script, "describeGuidance").split())
    assert "const day = classified.guidance_written_on;" in body
    assert "Array.from(new Set(answers.map(guidanceBy).filter(Boolean))).sort();" in body
    # Nothing is said when the day is not a date or no answer names a guidance model.
    assert (
        'if (typeof day !== "string" || !ISO_DATE_PATTERN.test(day) || models.length === 0)'
        ' return "";' in body
    )
    assert '" The guidance was written by " + models.join(" and ") +' in body
    # One day is stored for the file, and a later run rewrites only what is out of date.
    assert '", in a call of its own, the newest of it on " + day +' in body
    assert '". That call is told what the scanner found, and it may name"' in body
    assert "only where one of the project's sourced notes does." in body
    assert script.count("guidance_written_on") == 1
    render = _function(script, "renderFindingsPage")
    assert (
        "    note.textContent = describeClassified(classified, shown, rows.length, settled);\n"
        "    note.textContent += describeGuidance(classified, Array.from(answers.values()));\n"
        in render
    )
    for name in ("guidanceBy", "describeGuidance"):
        for sink in UNSAFE_SINKS:
            assert sink not in _function(script, name)
    assert "innerHTML" not in script


def test_the_published_corpus_answers_have_the_values_the_findings_page_reads() -> None:
    stored = _stored("classified_findings.json")
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(stored["guidance_written_on"]))
    answers = stored["classifications"]
    assert isinstance(answers, list) and len(answers) == 45
    assert {answer["guidance_model"] for answer in answers} == {"gpt-4o"}
    for answer in answers:
        text = answer["migration_guidance"]
        assert "<" not in text and ">" not in text and "\n" not in text


# --- The Method page ---------------------------------------------------------------------


def test_method_page_describes_the_guidance_step_with_the_measured_scores() -> None:
    page = " ".join((WEBSITE / "method.html").read_text(encoding="utf-8").split())
    assert "<h2>Guidance from the scanner's answer</h2>" in page
    assert "The guidance is written in a call of its own, after classification." in page
    assert "is refused and asked for again" in page
    points = load_points()
    usage_run = load_run(THIRD_RUN_PATH)
    old = score_texts(classifier_guidance(usage_run), points)
    large = next(arm for arm in load_guidance_run().arms if arm.model == "gpt-4o")
    new = score_texts(step_guidance(large.answers), points)
    assert (old.points_made, old.contradictions, new.points_made, new.contradictions) == (
        2,
        4,
        40,
        0,
    )
    assert load_guidance_run().run_on == "2026-12-30"
    assert (
        f"guidance from the classification call made {old.points_made} of {old.points} expected "
        f"points and contradicted the scanner or itself on {old.contradictions} findings. "
        f"Guidance from this step made {new.points_made} and contradicted neither on any, when "
        "measured again on 30 December 2026."
    ) in page
    assert len(re.findall(r"Guidance from this step made \d+", page)) == 1
    assert "The points are matched by keyword" in page
    assert "The guidance is still a model's writing and can be wrong." in page
    assert "A second call writes the guidance." in page


def test_readme_gives_the_same_scores_and_the_arithmetic_of_the_added_call() -> None:
    readme = " ".join((REPO_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "### Migration guidance" in readme
    assert "made 2 of the 46 and contradicted the scanner or itself on 4 findings" in readme
    assert "written by `gpt-4o`, made 40 and contradicted neither on any" in readme
    assert "the run of 27 December made 42 and the run of 23 December made 41" in readme
    sixth = next(arm for arm in load_guidance_run(SIXTH_RUN_PATH).arms if arm.model == "gpt-4o")
    assert score_texts(step_guidance(sixth.answers), load_points()).points_made == 42
    assert load_guidance_run(SIXTH_RUN_PATH).run_on == "2026-12-27"
    earlier = next(arm for arm in load_guidance_run(FOURTH_RUN_PATH).arms if arm.model == "gpt-4o")
    assert score_texts(step_guidance(earlier.answers), load_points()).points_made == 41
    assert load_guidance_run(FOURTH_RUN_PATH).run_on == "2026-12-23"
    newest = next(arm for arm in load_guidance_run().arms if arm.model == "gpt-4o")
    said = "must be updated to verify a post-quantum scheme"
    native = [answer.migration_guidance for answer in newest.answers if answer.line_number == 95]
    assert len(native) == 1 and said in native[0]
    assert (
        "A reading of the newest run's 20 texts found one false statement that no check "
        "caught: the text for `P256.sol:95` says that the line calling the P-256 precompile "
        f'"{said}", where the note it was shown says that the account contract is what is '
        "updated and the verifier is not."
    ) in readme
    assert "so which of the two is published was a matter of the sample. It is not fixed." in readme
    assert "The first of six runs passed the measure as first written" in readme
    assert (
        "The 10 published P-256 texts all name a scheme, say where it is verified and say "
        "that it is the account contract that changes. The first rewrite lost that last "
        "statement in 3 of them, and a rewording of the note on 30 December brought it back; one "
        "text still leaves out that the key holders need new keys."
    ) in readme
    assert "That is the run of 30 December 2026, made after the P-256 note had changed twice" in (
        readme
    )
    assert (
        "Of the two points lost, one is on a prompt that had not changed, which is how far two "
        "runs of one prompt differ, and one is on a P-256 finding."
    ) in readme
    assert "it cannot tell a true sentence from a false one that uses the same words" in readme
    large = next(arm for arm in load_guidance_run().arms if arm.model == "gpt-4o")
    assert (large.calls, round(large.cost_usd, 4)) == (20, 0.0654)
    assert round(large.cost_usd / large.calls, 4) == 0.0033
    assert "it cost $0.0033 a call" in readme
    assert "(20 calls for $0.0654)" in readme
    assert round(20 * large.cost_usd / large.calls, 2) == 0.07
    assert "so about $0.07 for 20 findings" in readme
    # Counted from the notes file: the README once said 24 after a 25th note was added.
    notes = load_reference_notes()
    assert len(notes) == 27
    assert f"reference_notes.json`: {len(notes)} short notes on the standards" in readme
    assert len(re.findall(r"\b\d+ short notes\b", readme)) == 1
    assert {note.checked_on for note in notes} == {"2026-12-23", "2026-12-26", "2026-12-27"}
    assert "it was checked against on 23, 26 or 27 December 2026." in readme
    assert "Writing it for the 52 stored findings cost $0.2617 in 77 calls" in readme
    assert "In the 382 calls made for this work, eight answers were refused" in readme
    assert (
        "Rewriting the 10 P-256 texts after their note was given the schemes to move to cost "
        "$0.0489 in 13" in readme
    )
    assert (
        "and rewriting them again on 30 December, after that note was reworded, cost $0.0376 in 10"
        in readme
    )
    assert (
        "Guidance that names a function the line is not in, or calls something a function "
        "that is not a function's name." in readme
    )
    assert (
        "Rewriting 21 texts after the scanner began to settle the difficulty of a line that "
        "checks no signer cost $0.0669 in 22" in readme
    )
    assert "giving two texts the check the scanner rewrote cost $0.0157 in 4." in readme
    assert (
        "Rewriting 7 of those texts after four notes changed cost $0.0471 in 12 more calls"
        in readme
    )
    corpus = _stored("classified_findings.json")
    samples = _stored("sample_classifications.json")
    before = 80 + 10  # calls the two classification runs recorded
    after = sum(r["calls"] for r in corpus["usage"]) + sum(r["calls"] for r in samples["usage"])
    assert after - before == 77 + 12 + 4 + 22 + 13 + 10
    measured = sum(load_guidance_run(path).calls for path in STORED_RUNS)
    assert measured == 160 + 42 + 42
    assert measured + (after - before) == 382  # the six measured runs and the stored guidance
    spent = float(corpus["cost_usd"]) + float(samples["cost_usd"]) - 0.132083 - 0.0098
    assert round(spent, 4) == 0.4779
    # The corpus file cost $0.403328 before the four calls of issue #236, and $0.419075 and
    # the samples file $0.047402 before the 22 calls of issue #238. It cost $0.476013 before
    # the 13 calls of issue #242 and $0.52487 before the 10 of issue #244, neither of which
    # wrote a sample text of its own.
    assert round(0.419075 - 0.403328, 4) == 0.0157
    by_kind = 0.476013 - 0.419075 + float(samples["cost_usd"]) - 0.047402
    assert round(by_kind, 4) == 0.0669
    assert round(0.52487 - 0.476013, 4) == 0.0489
    assert round(float(corpus["cost_usd"]) - 0.52487, 4) == 0.0376
    assert round(float(samples["cost_usd"]) - 0.047402, 4) == 0.01


def test_a_row_s_second_paragraph_sits_under_its_first() -> None:
    """Regression: on the Method page it sat in the first column, under the heading."""
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    assert ".row > h2 ~ p {\n  grid-column: 2;\n}" in css
    # Where a row is one column wide, there is no second column to sit in.
    narrow = css[
        css.index("  .row,\n  .sink-list li {\n    grid-template-columns: minmax(0, 1fr);") :
    ]
    assert "  .row > h2 ~ p {\n    grid-column: 1;\n  }" in narrow[:400]
    method = (WEBSITE / "method.html").read_text(encoding="utf-8")
    rows = re.findall(r'<article class="row">(.*?)</article>', method, flags=re.S)
    assert sum(row.count("<p>") == 2 for row in rows) == 2
    assert all(row.lstrip().startswith("<h2>") for row in rows)
