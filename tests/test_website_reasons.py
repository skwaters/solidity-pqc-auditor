"""Where a check found a stored reason false, the pages show the scanner's note and say so."""

from __future__ import annotations

import json
import re
from pathlib import Path

from llm.corpus_classifier import MAX_REFUSAL_CHARS, MAX_TEXT_CHARS
from schemas.audit_schema import MAX_SIGNER_NOTE_CHARS

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
UNSAFE_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")


def _function(script: str, name: str) -> str:
    start = script.index(f"function {name}(")
    end = script.index("\n}\n", start)
    return script[start : end + 3]


def _flat(script: str, name: str) -> str:
    return " ".join(_function(script, name).split())


def _constant(script: str, name: str) -> str:
    (value,) = re.findall(rf'^const {name} =\s+"([^"]*)";$', script, flags=re.MULTILINE)
    return value


def _auditor() -> str:
    return (WEBSITE / "auditor.js").read_text(encoding="utf-8")


def _findings() -> str:
    return (WEBSITE / "index.js").read_text(encoding="utf-8")


def _stored(name: str) -> list[dict[str, object]]:
    stored = json.loads((WEBSITE / "data" / name).read_text(encoding="utf-8"))
    answers = stored["classifications"]
    assert isinstance(answers, list)
    return answers


# --- The Findings page -------------------------------------------------------------------


def test_findings_script_takes_a_reason_as_refused_only_when_both_fields_are_text() -> None:
    body = _flat(_findings(), "reasonRefused")
    assert (
        "return ( Boolean(answer) && "
        'typeof answer.rationale_refused === "string" && '
        'answer.rationale_refused !== "" && '
        'typeof answer.scanner_note === "string" && '
        'answer.scanner_note !== "" );' in body
    )


def test_findings_script_shows_the_scanner_s_note_and_what_the_check_found() -> None:
    script = _findings()
    body = _flat(script, "reasonText")
    assert 'if (!answer) return "";' in body
    # A reason no check refused is shown as it was, and only when it is text.
    assert (
        "if (!reasonRefused(answer)) return "
        'typeof answer.rationale === "string" ? answer.rationale : "";' in body
    )
    assert (
        "return ( answer.scanner_note.slice(0, MAX_STORED_TEXT_CHARS) + SCANNER_NOTE_SHOWN + "
        'answer.rationale_refused.slice(0, MAX_STORED_TEXT_CHARS) + ".)" );' in body
    )
    # The model's sentence is not part of what is shown for a refused reason.
    refused_branch = body[body.index("return ( answer.scanner_note") :]
    assert "answer.rationale_refused" in refused_branch
    assert not re.search(r"answer\.rationale\b(?!_)", refused_branch)
    assert _constant(script, "SCANNER_NOTE_SHOWN") == (
        " (This is the scanner's note. A check refused the model's sentence: "
    )
    assert f"const MAX_STORED_TEXT_CHARS = {MAX_TEXT_CHARS};" in script
    assert max(MAX_REFUSAL_CHARS, MAX_SIGNER_NOTE_CHARS) <= MAX_TEXT_CHARS


def test_findings_script_writes_the_reason_as_text_in_the_reason_row() -> None:
    script = _findings()
    show = _function(script, "showClassification")
    assert 'setText("#i-rationale", reasonText(answer));' in show
    assert "answer.rationale" not in show
    assert "if (el) el.textContent = text;" in _function(script, "setText")
    assert script.count("rationale_refused") == 3
    assert script.count("scanner_note") == 3
    for name in ("reasonRefused", "reasonText", "describeRefused", "showClassification"):
        for sink in UNSAFE_SINKS:
            assert sink not in _function(script, name)
    assert "innerHTML" not in script
    page = (WEBSITE / "findings.html").read_text(encoding="utf-8")
    assert '<dt>Reason</dt>\n            <dd class="prose" id="i-rationale"></dd>' in page


def test_findings_note_counts_the_reasons_that_are_the_scanner_s() -> None:
    script = _findings()
    body = _flat(script, "describeRefused")
    assert "const count = answers.filter(reasonRefused).length;" in body
    assert 'if (count === 0) return "";' in body
    assert '" For " + String(count) + " of the findings the reason shown is the scanner\'s' in body
    assert 'own note, because a check found" + " the model\'s sentence false."' in body
    render = _function(script, "renderFindingsPage")
    assert (
        "    note.textContent += describeGuidance(classified, Array.from(answers.values()));\n"
        "    note.textContent += describeRefused(\n"
        "      rows.map(({ finding }) => answers.get(finding.finding_id) || null)\n"
        "    );\n" in render
    )
    # The note still says a reason is a model's judgement: that holds for the others.
    assert "The usage and the reasons are a" in _function(script, "describeClassified")


def test_the_published_corpus_answers_have_six_refused_reasons_the_findings_page_shows() -> None:
    answers = _stored("classified_findings.json")
    assert len(answers) == 45
    refused = [answer for answer in answers if answer["rationale_refused"]]
    assert len(refused) == 6
    for answer in answers:
        note, found = answer["scanner_note"], answer["rationale_refused"]
        assert isinstance(note, str) and isinstance(found, str)
        assert bool(note) == bool(found)
        assert len(note) <= MAX_SIGNER_NOTE_CHARS and len(found) <= MAX_REFUSAL_CHARS
        for text in (note, found):
            assert "<" not in text and ">" not in text and "\n" not in text
        # What the model said is kept in the file either way.
        assert isinstance(answer["rationale"], str) and answer["rationale"]
    assert sorted(str(answer["finding_id"]).split(":", 2)[2] for answer in refused) == [
        "ECDSA.sol:148:ecrecover",
        "EIP712Proxy.sol:388:ECDSA.",
        "EIP712Proxy.sol:429:ECDSA.",
        "SafeTransferLib.sol:583:permit",
        "VRF.sol:298:ecrecover",
        "VRF.sol:461:ecrecover",
    ]


# --- The Auditor page --------------------------------------------------------------------


def test_auditor_leaves_a_refused_reason_out_and_points_to_the_scanner_s_note() -> None:
    script = _auditor()
    body = _flat(script, "reasonShown")
    assert 'if (!answer) return "";' in body
    assert "const refused = answerText(answer.rationale_refused);" in body
    assert "if (!refused) return answerText(answer.rationale);" in body
    assert "return REASON_NOT_SHOWN + refused + REASON_SEE_WHY;" in body
    assert body.index("if (!refused)") < body.index("return REASON_NOT_SHOWN")
    assert _constant(script, "REASON_NOT_SHOWN") == (
        "Not shown. A check refused the model's sentence: "
    )
    assert _constant(script, "REASON_SEE_WHY") == (
        ". What the line does is in the scanner's note, under Why."
    )
    # The note itself comes from this scan, in the row above, and is not read from the file.
    assert "scanner_note" not in script
    assert script.count("rationale_refused") == 1
    page = " ".join((WEBSITE / "auditor.html").read_text(encoding="utf-8").split())
    assert page.index('<dt>Why</dt> <dd class="prose" id="d-signer-note"></dd>') < page.index(
        'id="d-reason"'
    )


def test_auditor_cuts_what_the_check_found_and_writes_it_as_text() -> None:
    script = _auditor()
    cut = _flat(script, "answerText")
    assert 'return typeof value === "string" ? value.slice(0, MAX_ANSWER_TEXT_CHARS) : "";' in cut
    show = _function(script, "showAnswer")
    assert 'document.querySelector("#d-reason").textContent = reasonShown(answer);' in show
    assert "answer.rationale" not in show
    for sink in UNSAFE_SINKS:
        assert sink not in script


def test_the_published_sample_answers_have_one_refused_reason_the_auditor_page_leaves_out() -> None:
    answers = _stored("sample_classifications.json")
    assert len(answers) == 20
    refused = [answer for answer in answers if answer["rationale_refused"]]
    assert [answer["finding_id"] for answer in refused] == ["ECDSA.sol:148:ecrecover"]
    assert refused[0]["rationale_refused"] == (
        "it names a function that starts below the line, which the line is not in: recover"
    )
    for answer in answers:
        assert isinstance(answer["rationale_refused"], str)
        assert bool(answer["rationale_refused"]) == bool(answer["scanner_note"])
    # The scanner's own note for that line names the function the line is in.
    scans = json.loads((WEBSITE / "data" / "sample_scans.json").read_text(encoding="utf-8"))
    assert "in library function tryRecover" in json.dumps(scans)
    assert "in library function tryRecover" in str(refused[0]["scanner_note"])
