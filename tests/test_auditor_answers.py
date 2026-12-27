"""What the Auditor page says about usage and migration (#206).

The page calls no model. These tests read the page's script as text: they hold its copy
of the scanner's settling rule to the Python rule, and they hold the order of the checks
that keep a stored model answer away from source it was not made for.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from llm.classifier import map_matched_pattern_to_primitive
from llm.corpus_classifier import MAX_TEXT_CHARS, StoredClassification
from llm.sample_classifier import DEFAULT_OUTPUT
from pipeline.sample_scans import sample_names
from scanner.signer_support import LABEL_KINDS, NO_ACCOUNT
from scanner.web import DEFAULT_FILE_NAME
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    SETTLED_WITHOUT_SIGNER,
    SETTLED_WITHOUT_SIGNER_REASONS,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"


def _script() -> str:
    return (WEBSITE / "auditor.js").read_text(encoding="utf-8")


def _findings_script() -> str:
    return (WEBSITE / "index.js").read_text(encoding="utf-8")


def _page() -> str:
    return " ".join((WEBSITE / "auditor.html").read_text(encoding="utf-8").split())


def _function(text: str, name: str) -> str:
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start)]


def _object(text: str, name: str) -> str:
    start = text.index(f"const {name} = {{")
    return text[start : text.index("\n};\n", start)]


def _labels(text: str, name: str) -> dict[str, str]:
    return dict(re.findall(r'^  (\w+): "([^"]+)",$', _object(text, name), flags=re.MULTILINE))


def _constant(text: str, name: str) -> str:
    (value,) = re.findall(rf'^const {name} =\s+"([^"]*)";$', text, flags=re.MULTILINE)
    return value


# --- The settling rule -------------------------------------------------------------------


def test_page_s_settling_rule_is_the_python_rule() -> None:
    block = _object(_script(), "SETTLED_DIFFICULTY")
    rows = re.findall(
        r'^  (\w+): \{\n    difficulty: "(\w+)",\n    reason:\n      "([^"]+)",\n  \},$',
        block,
        flags=re.MULTILINE,
    )
    assert [(support, difficulty) for support, difficulty, _reason in rows] == [
        (support.value, difficulty.value) for support, difficulty in SETTLED_DIFFICULTY.items()
    ]
    assert {support: reason for support, _difficulty, reason in rows} == {
        support.value: reason for support, reason in SETTLED_DIFFICULTY_REASONS.items()
    }
    # Every entry of the object was read: none is in a form the pattern above misses.
    assert block.count("difficulty:") == len(SETTLED_DIFFICULTY) == 6


def test_page_s_rule_by_kind_of_line_is_the_python_rule() -> None:
    block = _object(_script(), "SETTLED_WITHOUT_SIGNER")
    rows = re.findall(
        r'^  (\w+): \{\n    difficulty: "(\w+)",\n    reason:\n      "([^"]+)",\n  \},$',
        block,
        flags=re.MULTILINE,
    )
    assert [(kind, difficulty) for kind, difficulty, _reason in rows] == [
        (kind.value, difficulty.value) for kind, difficulty in SETTLED_WITHOUT_SIGNER.items()
    ]
    assert {kind: reason for kind, _difficulty, reason in rows} == {
        kind.value: reason for kind, reason in SETTLED_WITHOUT_SIGNER_REASONS.items()
    }
    assert block.count("difficulty:") == len(SETTLED_WITHOUT_SIGNER) == 6
    # The one signer answer the table is used for is the scanner's "no signer checked".
    assert _constant(_script(), "NO_SIGNER_CHECKED") == SignerSupport.NOT_APPLICABLE.value


def test_page_settles_from_this_scan_s_signer_answer_by_own_key_only() -> None:
    lines = [line.strip() for line in _function(_script(), "settledFor").splitlines()]
    assert lines == [
        "function settledFor(finding) {",
        "const support = signerOf(finding).signer_support;",
        "if (Object.hasOwn(SETTLED_DIFFICULTY, support)) return SETTLED_DIFFICULTY[support];",
        "const kind = String(finding.primitive_type);",
        "if (support !== NO_SIGNER_CHECKED || !Object.hasOwn(SETTLED_WITHOUT_SIGNER, kind)) "
        "return null;",
        "return SETTLED_WITHOUT_SIGNER[kind];",
    ]
    # Each table is indexed nowhere else, so a key every object has is never looked up,
    # and the kind of line is read only after the signer answer settled nothing.
    assert _script().count("SETTLED_DIFFICULTY[") == 1
    assert _script().count("SETTLED_WITHOUT_SIGNER[") == 1


def test_a_settled_difficulty_that_is_not_known_says_what_it_depends_on() -> None:
    lines = [line.strip() for line in _function(_script(), "settledLabel").splitlines()]
    assert lines == [
        "function settledLabel(finding, settled) {",
        'if (settled.difficulty !== "UNKNOWN") return labelFor(DIFFICULTY_LABELS, '
        "settled.difficulty);",
        "return signerOf(finding).signer_support === NO_SIGNER_CHECKED",
        "? DEPENDS_ON_USE_LABEL",
        ": SETTLED_UNKNOWN_LABEL;",
    ]
    assert _constant(_script(), "DEPENDS_ON_USE_LABEL") == "Depends on the use"
    assert _constant(_script(), "SETTLED_UNKNOWN_LABEL") == "Depends on callers"
    # The rule by kind gives "not known" for one kind, and the signer rule for one answer.
    unknown = MigrationDifficulty.UNKNOWN
    assert [kind for kind, value in SETTLED_WITHOUT_SIGNER.items() if value is unknown] == [
        PrimitiveType.MODEXP_PRECOMPILE
    ]
    assert [answer for answer, value in SETTLED_DIFFICULTY.items() if value is unknown] == [
        SignerSupport.CALLERS_UNKNOWN
    ]


def test_page_words_are_the_findings_page_s_words() -> None:
    script, findings = _script(), _findings_script()
    for name in ("USAGE_LABELS", "DIFFICULTY_LABELS"):
        assert _labels(script, name) == _labels(findings, name)
    assert list(_labels(script, "USAGE_LABELS")) == [member.value for member in UsageCategory]
    assert list(_labels(script, "DIFFICULTY_LABELS")) == [
        member.value for member in MigrationDifficulty
    ]
    for name in ("SETTLED_UNKNOWN_LABEL", "DEPENDS_ON_USE_LABEL", "MODEL_ESTIMATE_SUFFIX"):
        assert _constant(script, name) == _constant(findings, name)
    assert _constant(script, "SETTLED_BY_SCANNER") == "Settled by the scanner, with no model. "
    assert '"Settled by the scanner, with no model. " + reason' in findings


def test_a_label_is_looked_up_by_own_key_and_anything_else_is_no_label() -> None:
    body = " ".join(_function(_script(), "labelFor").split())
    assert (
        'return typeof value === "string" && Object.hasOwn(labels, value) ? labels[value] : "";'
        in body
    )
    script = _script()
    assert "USAGE_LABELS[" not in script
    assert "DIFFICULTY_LABELS[" not in script


# --- What a finding shows ----------------------------------------------------------------


def test_scanner_s_difficulty_is_used_before_any_stored_one() -> None:
    body = _function(_script(), "describeFinding")
    settled = body.index("if (settled) {")
    model = body.index('} else if (answer && answer.difficulty_by === "MODEL") {')
    assert body.index("const settled = settledFor(finding);") < settled < model
    assert "shown.migration = settledLabel(finding, settled);" in body
    assert "shown.setBy = SETTLED_BY_SCANNER + settled.reason;" in body
    # A stored reason is never shown: the scanner's sentence is the page's own copy.
    assert "difficulty_reason" not in _script()
    # A stored difficulty marked as the scanner's is not shown either: only this
    # scan's signer answer can settle one.
    assert 'difficulty_by === "SCANNER"' not in _script()


def test_a_model_s_estimate_is_marked_and_shown_only_when_it_is_a_value() -> None:
    body = _function(_script(), "describeFinding")
    assert "const estimate = labelFor(DIFFICULTY_LABELS, answer.migration_difficulty);" in body
    marked = body.index("shown.migration = estimate + MODEL_ESTIMATE_SUFFIX;")
    assert body.index("if (estimate) {") < marked
    assert "shown.setBy = MODEL_ESTIMATE_NOTE;" in body
    assert _constant(_script(), "MODEL_ESTIMATE_SUFFIX") == " (model's estimate)"
    note = " ".join(re.findall(r'"([^"]+)"', _between(_script(), "MODEL_ESTIMATE_NOTE")))
    assert "stored model's estimate" in " ".join(note.split())
    assert "another model may give a different one" in " ".join(note.split())


def _between(text: str, name: str) -> str:
    start = text.index(f"const {name} =")
    return text[start : text.index(";\n", start)]


def test_without_an_answer_the_page_says_what_is_needed_and_never_unclassified() -> None:
    script = _script()
    body = _function(script, "describeFinding")
    assert 'const usage = answer ? labelFor(USAGE_LABELS, answer.usage_category) : "";' in body
    assert "usage: usage || NEEDS_FULL_MODE" in body
    assert "migration: NEEDS_FULL_MODE" in body
    assert "setBy: NOT_SETTLED_NOTE" in body
    assert _constant(script, "NEEDS_FULL_MODE") == "Needs full mode"
    why = " ".join(re.findall(r'"([^"]+)"', _between(script, "NOT_SETTLED_NOTE")))
    assert "this page calls no model" in " ".join(why.split())
    for text in (script, (WEBSITE / "auditor.html").read_text(encoding="utf-8")):
        assert "unclassified" not in text.lower()
    assert "usageLabel" not in script and "migrationLabel" not in script


def test_stored_text_is_cut_to_the_schema_s_limit_and_written_as_text() -> None:
    script = _script()
    assert f"const MAX_ANSWER_TEXT_CHARS = {MAX_TEXT_CHARS};" in script
    cut = " ".join(_function(script, "answerText").split())
    assert 'return typeof value === "string" ? value.slice(0, MAX_ANSWER_TEXT_CHARS) : "";' in cut
    show = _function(script, "showAnswer")
    assert 'querySelector("#d-reason").textContent = reasonShown(answer);' in show
    reason = " ".join(_function(script, "reasonShown").split())
    assert "return answerText(answer.rationale);" in reason
    assert "? answerText(answer.migration_guidance)" in show
    assert 'querySelector("#d-model").textContent = answeredBy(answer);' in show
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script


def test_a_model_is_named_only_when_the_name_is_a_plain_model_name() -> None:
    script = _script()
    assert "const MODEL_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;" in script
    body = " ".join(_function(script, "answeredBy").split())
    assert (
        'if (!answer || typeof answer.model !== "string" || !MODEL_NAME_PATTERN.test(answer.model))'
        in body
    )
    assert "return answer.model + guidanceBy(answer) + STORED_ANSWER_SUFFIX;" in body
    assert _constant(script, "STORED_ANSWER_SUFFIX") == " (stored answer)"
    # The page's pattern accepts what the stored file accepts, and no markup.
    pattern = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
    for entry in _published():
        assert pattern.fullmatch(entry.model)
    assert pattern.fullmatch("<b>gpt</b>") is None
    assert pattern.fullmatch("a" * 101) is None


def _published() -> list[StoredClassification]:
    from llm.corpus_classifier import load_classified

    return load_classified(DEFAULT_OUTPUT).classifications


def test_stored_answer_rows_are_hidden_unless_there_is_an_answer() -> None:
    show = _function(_script(), "showAnswer")
    assert 'document.querySelectorAll("#detail .stored-only").forEach((element) => {' in show
    assert "element.hidden = !answer;" in show
    page = _page()
    detail = page[page.index('id="detail"') : page.index('<pre id="d-context">')]
    assert re.findall(r'<dt class="stored-only" hidden>([^<]+)</dt> <dd([^>]*)></dd>', detail) == [
        ("Model's reason", ' class="prose stored-only" id="d-reason" hidden'),
        ("Model's guidance", ' class="prose stored-only" id="d-guidance" hidden'),
        ("Answered by", ' class="stored-only" id="d-model" hidden'),
    ]
    assert detail.count("stored-only") == 6
    for element_id in ("d-usage", "d-mig", "d-mig-by", "d-reason", "d-guidance", "d-model"):
        assert page.count(f'id="{element_id}"') == 1
        assert f'"#{element_id}"' in _script()


# --- Which findings get a stored answer --------------------------------------------------


def test_pasted_source_gets_no_stored_answer_and_fetches_none() -> None:
    body = _function(_script(), "answersFor")
    pasted = body.index("if (fileName === PASTED_NAME) return none;")
    assert body.index("const none = findings.map(() => null);") < pasted
    assert pasted < body.index("const stored = await loadSampleAnswers();")
    # Typing in the box makes the source pasted, whatever sample was chosen.
    assert 'source.addEventListener("input", () => {\n    fileName = PASTED_NAME;' in _script()
    assert DEFAULT_FILE_NAME not in sample_names()


def test_an_answer_is_shown_only_for_the_source_it_was_stored_with() -> None:
    script = _script()
    body = _function(script, "answersFor")
    steps = [
        "const id = `${fileName}:${finding.line_number}:${finding.matched_pattern}`;",
        "const entry = byId.get(id);",
        'if (!entry || typeof entry.context_sha256 !== "string") return null;',
        "if (!SHA256_PATTERN.test(entry.context_sha256)) return null;",
        "const digest = await digestOf(String(finding.context_window));",
        "return digest === entry.context_sha256 ? entry : null;",
    ]
    places = [body.index(step) for step in steps]
    assert places == sorted(places)
    assert "} catch (_error) {\n        return null;" in body
    assert "const SHA256_PATTERN = /^[0-9a-f]{64}$/;" in script
    # A browser with no digest gives "", which is no stored digest.
    digest = _function(script, "digestOf")
    assert 'if (!globalThis.crypto || !globalThis.crypto.subtle) return "";' in digest
    assert 'globalThis.crypto.subtle.digest("SHA-256", bytes)' in digest
    assert "new TextEncoder().encode(text)" in digest
    assert re.fullmatch(r"[0-9a-f]{64}", "") is None


def test_entries_that_are_not_answers_are_passed_over() -> None:
    body = _function(_script(), "answersFor")
    assert "if (!stored) return none;" in body
    assert (
        'if (entry && typeof entry === "object" && typeof entry.finding_id === "string") {' in body
    )


def test_page_works_without_the_stored_answers() -> None:
    script = _script()
    body = _function(script, "loadSampleAnswers")
    assert "const response = await fetch(SAMPLE_ANSWERS_URL);" in body
    assert "if (!response.ok) return null;" in body
    assert "return stored && Array.isArray(stored.classifications) ? stored : null;" in body
    assert "} catch (_error) {\n      return null;" in body
    render = _function(script, "renderFindings")
    assert "const answers = Array.isArray(stored) ? stored : [];" in render
    assert "const answer = answers[index] || null;" in render
    assert "showAnswer(finding, answer);" in render


def test_page_reads_only_its_own_data_files_and_sends_nothing() -> None:
    script = _script()
    assert re.findall(r'^const [A-Z_]+_URL = "([^"]+)";$', script, flags=re.MULTILINE) == [
        "scan-worker.mjs",
        "data/sample_scans.json",
        "data/sample_classifications.json",
    ]
    assert re.findall(r"fetch\(([^)]*)\)", script) == [
        "SAMPLE_ANSWERS_URL",
        "STORED_SCANS_URL",
        "`samples/${encodeURIComponent(name",
    ]
    for word in (
        "XMLHttpRequest",
        "sendBeacon",
        "WebSocket",
        'method: "POST"',
        "http://",
        "https://",
    ):
        assert word not in script


def test_a_live_scan_fetches_its_answers_before_checking_it_is_still_the_newest() -> None:
    script = _script()
    start = script.index("  const run = async () => {")
    body = script[start : script.index("\n  };\n", start)]
    scanned = body.index("const findings = await scanner.scan(text, name);")
    answers = body.index("const stored = await answersFor(name, findings);")
    newest = body.index("if (turn !== latest) return;", answers)
    shown = body.index(
        "renderFindings(name, findings, `Scanned in your browser in ${elapsed} ms.`, stored);"
    )
    assert scanned < answers < newest < shown
    assert script.count("renderFindings(") == 3


# --- The page's words --------------------------------------------------------------------


def test_page_says_where_each_answer_comes_from() -> None:
    page = _page()
    caption = (
        "<caption>What the scanner finds. It sets migration difficulty itself where its "
        "signer answer decides it, and by the kind of line where no signer is checked. Usage "
        "and guidance need a model, which this page never calls: an unedited sample shows a "
        "stored model answer, and pasted code shows none.</caption>"
    )
    assert caption in page
    assert "Nothing you paste is uploaded" in page


def test_method_page_and_readme_say_what_the_auditor_page_shows() -> None:
    method = " ".join((WEBSITE / "method.html").read_text(encoding="utf-8").split())
    assert (
        "Scan-only asks no model and leaves usage unset. The Auditor page runs scan-only in "
        "the browser: it shows the scanner's difficulty where the scanner settles one, and a "
        "stored model answer for its unedited samples."
    ) in method
    assert "unclassified" not in method.lower()
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "**What the page says about usage and migration.** The page calls no model" in readme
    assert 'Its usage reads "Needs full mode"' in readme
    assert "the scanner's line is the one the project stands behind" in readme


def test_stored_answers_file_is_one_the_site_serves() -> None:
    assert DEFAULT_OUTPUT.parent == WEBSITE / "data"
    assert f'const SAMPLE_ANSWERS_URL = "data/{DEFAULT_OUTPUT.name}";' in _script()


def test_the_page_names_a_kind_of_line_as_the_rule_does() -> None:
    """The page takes a finding's kind from the scanner bundle and looks it up in its table."""
    bundle = json.loads((WEBSITE / "data" / "scanner_bundle.json").read_text(encoding="utf-8"))
    kinds = bundle["kinds"]
    no_account = [label for label, kind in LABEL_KINDS.items() if kind == NO_ACCOUNT]
    for label in [*no_account, "ecrecover"]:
        assert kinds[label] == map_matched_pattern_to_primitive(label).value, label
        assert PrimitiveType(kinds[label]) in SETTLED_WITHOUT_SIGNER, label
    body = _function(_script(), "readOutcome")
    assert "primitive_type: kindOf(kinds, pattern)," in body
    # A label the bundle does not know gets a kind that is in neither table.
    assert '"UNKNOWN"' in _function(_script(), "kindOf")
    assert "UNKNOWN" not in {kind.value for kind in SETTLED_WITHOUT_SIGNER}
