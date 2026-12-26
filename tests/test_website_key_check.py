"""The pages show the scanner's key-check note as text, and no row where there is none."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from schemas.audit_schema import MAX_KEY_CHECK_NOTE_CHARS

WEBSITE = Path(__file__).resolve().parents[1] / "website"

UNSAFE_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")

PAGES = (
    ("findings.html", "index.js", "i-key-check", "#index-detail .key-check"),
    ("auditor.html", "auditor.js", "d-key-check", "#detail .key-check"),
)


def _read(name: str) -> str:
    return (WEBSITE / name).read_text(encoding="utf-8")


def _function(script: str, name: str) -> str:
    start = script.index(f"function {name}(")
    end = script.index("\n}\n", start)
    return script[start : end + 3]


def _flat(script: str, name: str) -> str:
    return " ".join(_function(script, name).split())


@pytest.mark.parametrize(("page", "script", "row", "selector"), PAGES)
def test_the_row_is_in_the_page_and_hidden_until_a_note_is_shown(
    page: str, script: str, row: str, selector: str
) -> None:
    html = _read(page)
    assert html.count('<dt class="key-check" hidden>What a fix needs</dt>') == 1
    assert html.count(f'<dd class="prose key-check" id="{row}" hidden></dd>') == 1
    assert html.count("key-check") == 3


@pytest.mark.parametrize(("page", "script", "row", "selector"), PAGES)
def test_the_note_is_taken_only_as_text_and_cut_at_the_schema_limit(
    page: str, script: str, row: str, selector: str
) -> None:
    source = _read(script)
    (limit,) = re.findall(r"^const MAX_KEY_CHECK_NOTE_CHARS = (\d+);$", source, flags=re.MULTILINE)
    assert int(limit) == MAX_KEY_CHECK_NOTE_CHARS
    body = _flat(source, "keyCheckNote")
    assert 'finding && typeof finding === "object" ? finding.key_check_note : ""' in body
    assert 'typeof note === "string" ? note.slice(0, MAX_KEY_CHECK_NOTE_CHARS) : ""' in body
    assert not any(sink in body for sink in UNSAFE_SINKS)


@pytest.mark.parametrize(("page", "script", "row", "selector"), PAGES)
def test_the_row_is_written_as_text_and_hidden_where_the_note_is_empty(
    page: str, script: str, row: str, selector: str
) -> None:
    body = _flat(_read(script), "showKeyCheck")
    assert "const note = keyCheckNote(finding);" in body
    assert f"#{row}" in body
    assert "textContent = note" in body or f'setText("#{row}", note)' in body
    assert f'document.querySelectorAll("{selector}").forEach((element) => {{' in body
    assert "element.hidden = !note;" in body
    assert not any(sink in body for sink in UNSAFE_SINKS)


def test_the_findings_page_writes_text_through_text_content() -> None:
    body = _flat(_read("index.js"), "setText")
    assert "textContent" in body
    assert not any(sink in body for sink in UNSAFE_SINKS)


def test_the_findings_page_shows_the_note_when_a_finding_is_opened() -> None:
    assert "showKeyCheck(finding);" in _function(_read("index.js"), "showFinding")


def test_the_auditor_shows_the_note_when_a_row_is_opened() -> None:
    script = _read("auditor.js")
    call = script.index("  showKeyCheck(finding);")
    note = script.rindex('document.querySelector("#d-signer-note")', 0, call)
    assert script.count("showKeyCheck(finding);") == 1
    assert call - note < 400


def test_the_auditor_keeps_the_note_of_a_scan_run_in_the_browser() -> None:
    """Regression: the note of a live scan was dropped, so pasted code never showed the row."""
    body = _flat(_read("auditor.js"), "readOutcome")
    assert (
        "...signerOf(item), key_check_note: keyCheckNote(item),"
        " key_check_call: keyCheckCall(item), };" in body
    )
    assert "item.key_check_note" not in body
    assert "item.key_check_call" not in body


@pytest.mark.parametrize("script", ["index.js", "auditor.js"])
def test_the_scripts_use_no_unsafe_sink_at_all(script: str) -> None:
    source = _read(script)
    assert not any(sink in source for sink in UNSAFE_SINKS)


@pytest.mark.parametrize("name", ["findings_index.json", "sample_scans.json"])
def test_no_published_note_is_longer_than_the_pages_show(name: str) -> None:
    text = _read(f"data/{name}")
    notes = re.findall(r'"key_check_note": ("(?:[^"\\]|\\.)*")', text)
    assert notes
    shown = [json.loads(note) for note in notes]
    assert any(shown)
    assert all(len(note) <= MAX_KEY_CHECK_NOTE_CHARS for note in shown)
    assert all("<" not in note and ">" not in note for note in shown)
