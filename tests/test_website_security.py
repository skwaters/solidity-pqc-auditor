"""What the published pages may load and run."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from pipeline.web_runtime import PYODIDE_VERSION, RUNTIME_FILES
from pipeline.web_scanner import ENTRY_FUNCTION, ENTRY_MODULE, load_bundle
from scanner.limits import MAX_UNTRUSTED_FINDINGS
from scanner.web import DEFAULT_FILE_NAME, WEB_MAX_SOURCE_CHARS
from schemas.audit_schema import MigrationDifficulty, UsageCategory

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
PAGES = sorted(WEBSITE.glob("*.html"))
PAGE_NAMES = [page.name for page in PAGES]

EXPECTED_POLICY = {
    "default-src": ["'none'"],
    "script-src": ["'self'"],
    "worker-src": ["'self'"],
    "connect-src": ["'self'"],
    "style-src": ["'self'"],
    "font-src": ["'self'"],
    "img-src": ["'self'", "data:"],
    "base-uri": ["'none'"],
    "form-action": ["'none'"],
}


class _Page(HTMLParser):
    """Collect the parts of a page that decide what it may load and run."""

    def __init__(self) -> None:
        super().__init__()
        self.policies: list[str] = []
        self.scripts: list[dict[str, str | None]] = []
        self.inline_script_text = ""
        self.attributes: list[tuple[str, str, str | None]] = []
        self.tags: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        named = dict(attrs)
        for name, value in attrs:
            self.attributes.append((tag, name, value))
        if tag == "meta" and (named.get("http-equiv") or "").lower() == "content-security-policy":
            self.policies.append(named.get("content") or "")
        if tag == "script":
            self.scripts.append(named)
            self._in_script = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.inline_script_text += data


def _parse(name: str) -> _Page:
    page = _Page()
    page.feed((WEBSITE / name).read_text(encoding="utf-8"))
    return page


def _directives(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        words = part.split()
        if words:
            assert words[0] not in directives, f"{words[0]} is given twice"
            directives[words[0]] = words[1:]
    return directives


def test_there_are_pages_to_check() -> None:
    assert set(PAGE_NAMES) >= {"index.html", "findings.html", "auditor.html", "method.html"}


# --- Content-Security-Policy --------------------------------------------------------------


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_has_the_site_policy(name: str) -> None:
    (policy,) = _parse(name).policies
    assert _directives(policy) == EXPECTED_POLICY


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_policy_comes_before_anything_the_page_loads(name: str) -> None:
    """A policy in a meta tag only governs what follows it."""
    text = (WEBSITE / name).read_text(encoding="utf-8")
    policy_at = text.index("Content-Security-Policy")
    for marker in ("<link", "<script", "<style", "<img"):
        if marker in text:
            assert policy_at < text.index(marker), marker


def test_policy_allows_no_inline_or_evaluated_code() -> None:
    for sources in EXPECTED_POLICY.values():
        assert "'unsafe-inline'" not in sources
        assert "'unsafe-eval'" not in sources
        assert "*" not in sources
    assert EXPECTED_POLICY["script-src"] == ["'self'"]
    assert EXPECTED_POLICY["connect-src"] == ["'self'"]


def test_policy_names_no_other_site() -> None:
    """Regression: the pages once took their stylesheet and fonts from a font service."""
    for directive, sources in EXPECTED_POLICY.items():
        assert set(sources) <= {"'none'", "'self'", "data:"}, directive
    assert EXPECTED_POLICY["style-src"] == ["'self'"]
    assert EXPECTED_POLICY["font-src"] == ["'self'"]
    assert EXPECTED_POLICY["img-src"] == ["'self'", "data:"]


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_names_no_font_service(name: str) -> None:
    text = (WEBSITE / name).read_text(encoding="utf-8")
    for host in ("fonts.googleapis.com", "fonts.gstatic.com"):
        assert host not in text
    assert "preconnect" not in text
    assert "dns-prefetch" not in text


def test_stylesheet_loads_only_the_site_own_font_files() -> None:
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    assert "@import" not in css
    assert "//" not in css
    targets = re.findall(r"url\(([^)]*)\)", css)
    assert len(targets) == 2
    for target in targets:
        match = re.fullmatch(r'"(fonts/[a-z0-9-]+\.woff2)"', target)
        assert match is not None, target
        assert (WEBSITE / match.group(1)).is_file()


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("default-src 'none'", {"default-src": ["'none'"]}),
        ("a 1 2;  b  3 ; ;", {"a": ["1", "2"], "b": ["3"]}),
        ("", {}),
    ],
)
def test_directives(policy: str, expected: dict[str, list[str]]) -> None:
    assert _directives(policy) == expected


def test_directive_given_twice_is_an_error() -> None:
    with pytest.raises(AssertionError, match="given twice"):
        _directives("script-src 'self'; script-src *")


# --- Nothing on a page that the policy would have to block -------------------------------------


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_has_no_inline_script(name: str) -> None:
    page = _parse(name)
    assert page.inline_script_text.strip() == ""
    assert page.scripts, "every page loads the navigation script"
    for script in page.scripts:
        source = script.get("src") or ""
        assert re.fullmatch(r"[a-z-]+\.js", source), source
        assert (WEBSITE / source).is_file()
        assert "integrity" not in script or script["integrity"]


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_has_no_inline_style_or_event_handler(name: str) -> None:
    page = _parse(name)
    assert "style" not in page.tags
    for tag, attribute, _value in page.attributes:
        assert attribute != "style", f"<{tag} style=...>"
        assert not attribute.startswith("on"), f"<{tag} {attribute}=...>"


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_embeds_nothing_from_elsewhere(name: str) -> None:
    page = _parse(name)
    assert not set(page.tags) & {"iframe", "object", "embed", "base", "form", "frame"}
    for tag, attribute, value in page.attributes:
        if attribute == "src":
            assert value is not None and "//" not in value and not value.startswith("/"), value
        if tag == "link" and attribute == "href":
            assert value is not None and "//" not in value and not value.startswith("/"), value
        if attribute in {"href", "src"} and value is not None:
            assert not value.strip().lower().startswith(("javascript:", "data:", "vbscript:"))


# --- The Auditor page's own scripts ------------------------------------------------------------

AUDITOR_SCRIPTS = ["auditor.js", "site.js", "scan-worker.mjs"]
_HTML_SINKS = [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    'setTimeout("',
    "setTimeout('",
    "srcdoc",
    "importScripts",
]


@pytest.mark.parametrize("name", [*AUDITOR_SCRIPTS, "index.js", "survey.js", "comparison.js"])
@pytest.mark.parametrize("sink", _HTML_SINKS)
def test_page_scripts_never_write_html_or_evaluate_text(name: str, sink: str) -> None:
    assert sink not in (WEBSITE / name).read_text(encoding="utf-8")


def test_every_page_script_is_checked_for_html_sinks() -> None:
    scripts = {path.name for path in WEBSITE.iterdir() if path.suffix in {".js", ".mjs"}}
    assert scripts == {*AUDITOR_SCRIPTS, "index.js", "survey.js", "comparison.js"}


@pytest.mark.parametrize("name", AUDITOR_SCRIPTS)
def test_auditor_scripts_contact_no_other_host(name: str) -> None:
    text = (WEBSITE / name).read_text(encoding="utf-8")
    assert "http://" not in text
    assert "https://" not in text
    assert "127.0.0.1" not in text
    assert "localhost" not in text
    assert "cdn." not in text


def test_auditor_page_loads_its_scripts_from_the_site() -> None:
    sources = [script.get("src") for script in _parse("auditor.html").scripts]
    assert sources == ["site.js", "auditor.js"]


def test_page_script_states_the_limits_the_scanner_applies() -> None:
    text = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    assert f"const MAX_SOURCE_CHARS = {WEB_MAX_SOURCE_CHARS};" in text
    assert f"const MAX_FINDINGS = {MAX_UNTRUSTED_FINDINGS};" in text
    assert f'const PASTED_NAME = "{DEFAULT_FILE_NAME}";' in text
    assert f"{WEB_MAX_SOURCE_CHARS:,} characters" in text
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    assert f"{WEB_MAX_SOURCE_CHARS:,} characters" in html


def test_page_script_stops_a_slow_scan_and_checks_size_first() -> None:
    text = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    assert "const SCAN_TIMEOUT_MS = 10000;" in text
    assert "worker.terminate()" in text
    assert text.index("text.length > MAX_SOURCE_CHARS") < text.index("scanner.scan(text, name)")
    assert 'new Worker(SCAN_WORKER_URL, { type: "module" })' in text
    assert "textContent" in text


def _function_body(text: str, opening: str) -> str:
    """The text of the arrow function that starts at ``opening``, up to its closing line."""
    start = text.index(opening)
    return text[start : text.index("\n  };\n", start)]


def test_scan_button_is_disabled_for_the_length_of_a_sample_load() -> None:
    """Regression: a scan started while a sample was loading discarded that sample."""
    text = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    body = _function_body(text, "  const applySample = async () => {")
    disable = body.index("scan.disabled = true;")
    load = body.index("await loadSample(name)")
    put = body.index("source.value = text;")
    assert disable < load < put
    # The button is enabled again only after the sample is in the text box, or
    # when the load failed, and only by the newest sample choice.
    enables = [
        index for index in range(len(body)) if body.startswith("scan.disabled = false;", index)
    ]
    assert len(enables) == 3
    failed_load, before_scan, after_stored = enables
    assert load < failed_load < put < before_scan < after_stored
    assert "if (turn === latest) {\n        scan.disabled = false;" in body
    assert "if (turn === latest) scan.disabled = false;" in body
    # Nothing but a newer sample choice may supersede a load in flight.
    assert body.index("if (turn !== latest) return;") < put
    assert body.count("if (turn !== latest) return;") == 1


def test_stored_result_is_shown_only_while_it_is_still_the_newest() -> None:
    text = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    body = _function_body(text, "  const showStored = async (name, note, turn) => {")
    # The stored answers are fetched before the check, so a newer choice still wins.
    answers = body.index("const stored = await answersFor(name, findings);")
    shown = body.index("if (turn === latest) renderFindings(name, findings, note, stored);")
    assert answers < shown
    assert text.count("await showStored(") == 2
    assert text.count("turn,\n          );") + text.count(", turn);") == 2


def test_worker_loads_the_runtime_from_the_site_only() -> None:
    text = (WEBSITE / "scan-worker.mjs").read_text(encoding="utf-8")
    imports = re.findall(r'^import .* from "([^"]+)";$', text, flags=re.MULTILINE)
    assert imports == ["./vendor/pyodide/pyodide.mjs"]
    assert 'new URL("./vendor/pyodide/", import.meta.url)' in text
    # No dynamic import: the one static import above is everything the worker loads.
    assert re.search(r"(?<![\w.])import\(", text) is None
    assert "pyodide.mjs" in RUNTIME_FILES


def test_worker_runs_the_bundle_entry_point() -> None:
    text = (WEBSITE / "scan-worker.mjs").read_text(encoding="utf-8")
    assert f'const ENTRY_MODULE = "{ENTRY_MODULE}";' in text
    assert f'const ENTRY_FUNCTION = "{ENTRY_FUNCTION}";' in text
    assert "loadPackage" not in text
    assert "micropip" not in text


def test_worker_writes_only_the_paths_the_bundle_holds() -> None:
    text = (WEBSITE / "scan-worker.mjs").read_text(encoding="utf-8")
    (pattern,) = re.findall(r"const BUNDLE_PATH = /(.+)/;", text)
    allowed = re.compile(pattern.replace("\\/", "/"))
    bundle = load_bundle()
    assert all(allowed.fullmatch(path) for path in bundle.files)
    for path in ["scanner/../x.py", "/scanner/x.py", "scanner/x.js", "scanner/a/b.py", "x.py", ""]:
        assert allowed.fullmatch(path) is None, path


def test_auditor_page_names_the_pinned_runtime_version() -> None:
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    assert f'<span id="runtime-version">{PYODIDE_VERSION}</span>' in html
    assert "MPL-2.0" in html
    assert "Nothing you paste is uploaded" in html


def test_bundle_is_valid_json_the_worker_can_read() -> None:
    bundle = json.loads((WEBSITE / "data" / "scanner_bundle.json").read_text(encoding="utf-8"))
    assert isinstance(bundle["files"], dict)
    assert isinstance(bundle["kinds"], dict)
    assert all(isinstance(text, str) for text in bundle["files"].values())


# --- Deploy ---------------------------------------------------------------------------------


def test_deploy_fetches_the_pinned_runtime_before_uploading() -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    fetch = "run: python3 src/pipeline/web_runtime.py"
    assert fetch in workflow
    assert workflow.index(fetch) < workflow.index("actions/upload-pages-artifact")
    assert '"src/pipeline/web_runtime.py"' in workflow
    assert "pip install" not in workflow
    assert "curl" not in workflow


def test_readme_says_how_to_preview_the_auditor_page() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "python -m pipeline.web_scanner" in readme
    assert "python src/pipeline/web_runtime.py" in readme
    assert "never uploaded" in readme


# --- The Findings page -------------------------------------------------------------------------


def _named_function(text: str, name: str) -> str:
    """The text of the top-level function ``name``, up to its closing line."""
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start)]


def test_findings_page_has_the_package_table_and_the_upstream_fields() -> None:
    page = (WEBSITE / "findings.html").read_text(encoding="utf-8")
    for element_id in [
        "packages-note",
        "packages-table",
        "packages-head",
        "packages-rows",
        "packages-total",
        "i-package",
        "i-upstream",
    ]:
        assert page.count(f'id="{element_id}"') == 1, element_id
    # The table is shown only once the script has filled it in.
    assert '<table class="matrix" id="packages-table" hidden>' in page
    assert "<a " not in page[page.index("<main") : page.index("</main>")]


def test_findings_script_names_no_host_but_github() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    hosts = re.findall(r"https?:(?:\\/\\/|//)([A-Za-z0-9.\\-]+)", text)
    assert hosts
    assert {host.replace("\\", "") for host in hosts} == {"github.com"}
    assert "http:" not in text


def test_findings_script_sets_a_link_only_through_the_checked_builder() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    builder = _named_function(text, "externalLink")
    check = builder.index('if (typeof url !== "string" || !pattern.test(url)) return null;')
    assert check < builder.index("link.href = url;")
    assert 'link.target = "_blank";' in builder
    assert 'link.rel = "noopener noreferrer";' in builder
    assert "link.textContent = text;" in builder
    # No other place gives an element an address.
    assert text.count(".href") == 1
    assert 'setAttribute("href"' not in text
    assert "location" not in text
    assert "window.open" not in text
    # Each caller names one of the two patterns.
    calls = re.findall(r"externalLink\(\s*([^,]+),\s*([A-Z_]+),", text)
    assert sorted(pattern for _address, pattern in calls) == [
        "LINE_URL_PATTERN",
        "REPOSITORY_PATTERN",
    ]


def test_findings_script_leaves_a_key_on_a_link_to_the_link() -> None:
    """A row opens its detail on Enter. A link inside the row must still open on Enter."""
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    row = _named_function(text, "findingRow")
    guard = row.index("if (event.target !== tr) return;")
    assert row.index('tr.addEventListener("keydown"') < guard < row.index("event.preventDefault()")


def test_findings_script_reads_counts_as_numbers() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    cell = _named_function(text, "countCell")
    assert "Number.isInteger(count) && count > 0 ? count : 0" in cell
    assert "Object.hasOwn(counts, kind.kind)" in _named_function(text, "packageRow")


# --- Model classifications on the Findings page ------------------------------------------------


def _label_keys(text: str, name: str) -> list[str]:
    """The keys of the object literal ``name`` in a script."""
    start = text.index(f"const {name} = {{")
    body = text[start : text.index("};", start)]
    return re.findall(r"^\s+([A-Z0-9_]+): \"[^\"<>&]+\",$", body, flags=re.MULTILINE)


def test_findings_page_has_the_classification_fields() -> None:
    page = (WEBSITE / "findings.html").read_text(encoding="utf-8")
    for element_id in [
        "classified-note",
        "i-usage",
        "i-difficulty",
        "i-rationale",
        "i-guidance",
        "i-model",
    ]:
        assert page.count(f'id="{element_id}"') == 1, element_id
    # The note is shown only when stored classifications were loaded.
    assert '<p class="note" id="classified-note" hidden></p>' in page
    assert '<th scope="col">Usage</th>' in page
    assert '<th scope="col">Migration</th>' in page


def test_findings_script_has_a_label_for_every_usage_and_difficulty() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert _label_keys(text, "USAGE_LABELS") == [member.value for member in UsageCategory]
    assert _label_keys(text, "DIFFICULTY_LABELS") == [
        member.value for member in MigrationDifficulty
    ]


def test_findings_script_shows_an_unknown_value_as_text_not_as_a_property() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    label = _named_function(text, "labelFor")
    assert 'if (typeof value !== "string") return "";' in label
    assert "Object.hasOwn(labels, value) ? labels[value] : value" in label


def test_findings_script_reads_only_the_site_data_files() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    urls = re.findall(r"const [A-Z_]+_URL = \"([^\"]+)\";", text)
    assert sorted(urls) == [
        "data/benchmarks.json",
        "data/classified_findings.json",
        "data/findings_index.json",
        "data/sink_kinds.json",
    ]
    assert re.findall(r"fetch\(([^)]*)\)", text) == [
        "INDEX_URL",
        "CLASSIFIED_URL",
        "BENCHMARKS_URL",
        "SINK_KINDS_URL",
    ]


def test_findings_page_works_without_stored_classifications() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    loader = _named_function(text, "loadClassified")
    assert "if (!response.ok) return null;" in loader
    assert "} catch (_error) {\n    return null;" in loader
    assert "Array.isArray(stored.classifications) ? stored : null" in loader
    row = _named_function(text, "findingRow")
    assert 'labelFor(USAGE_LABELS, answer.usage_category) : "Unclassified"' in row


def test_findings_script_says_the_classification_is_a_model_judgement() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    note = _named_function(text, "describeClassified")
    assert "come from the scanner" in note
    assert "The usage and the reasons are a" in note
    assert "model's judgement and can be wrong" in note
    # The difficulty is no longer called a model's judgement as a whole: the note counts
    # the findings the scanner settles and says the rest are a model's estimate.
    assert "The usage, the difficulty" not in note
    assert (
        '" is settled by the scanner: from who can sign at the line, or from the kind of line" +\n'
        '    " where no signer is checked." +\n'
        "    describeEstimates(shown - settled)\n" in note
    )
    # The sentence about a model's estimate is written only when some difficulty is one.
    estimates = _named_function(text, "describeEstimates")
    assert 'if (count <= 0) return "";' in estimates
    assert "String(count)" in estimates
    assert "it is a model's estimate, which a second model often does not share." in estimates
    assert "model's estimate" not in note


def test_findings_page_says_who_set_each_difficulty() -> None:
    page = (WEBSITE / "findings.html").read_text(encoding="utf-8")
    assert page.count('id="i-difficulty-reason"') == 1
    assert (
        '<dt>Migration set by</dt>\n            <dd class="prose" id="i-difficulty-reason">' in page
    )
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    show = _named_function(text, "showClassification")
    assert show.startswith("function showClassification(answer, finding) {")
    assert 'setText("#i-difficulty", difficultyText(answer, finding));' in show
    assert 'setText("#i-difficulty-reason", difficultyReason(answer));' in show
    assert "  showClassification(answer, finding);" in _named_function(text, "showFinding")
    row = _named_function(text, "findingRow")
    assert 'tableCell("td", difficultyText(answer, finding))' in row


def test_findings_note_counts_the_findings_the_scanner_settles() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    render = _named_function(text, "renderFindingsPage")
    assert (
        "    const settled = rows.filter(({ finding }) =>\n"
        "      settledByScanner(answers.get(finding.finding_id))\n"
        "    ).length;\n" in render
    )
    assert "describeClassified(classified, shown, rows.length, settled);" in render
    assert "note.dataset.settledCount = String(settled);" in render
    note = _named_function(text, "describeClassified")
    assert note.startswith("function describeClassified(classified, shown, total, settled) {")
    assert (
        '    " model\'s judgement and can be wrong. The migration difficulty of " +\n'
        "    String(settled) +\n"
        '    " of the " +\n'
        "    String(shown) +\n" in note
    )


def test_stored_difficulty_fields_reach_the_page_as_text_only() -> None:
    """``difficulty_by`` is compared with one value and ``difficulty_reason`` is set as text."""
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert text.count("difficulty_by") == 1
    assert 'answer.difficulty_by === "SCANNER"' in _named_function(text, "settledByScanner")
    reason = _named_function(text, "difficultyReason")
    assert text.count("difficulty_reason") == 2
    assert 'typeof answer.difficulty_reason === "string" ? answer.difficulty_reason : ""' in reason
    assert "if (!settledByScanner(answer)) return MODEL_ESTIMATE_NOTE;" in reason
    setter = _named_function(text, "setText")
    assert "el.textContent = text" in setter
    for name in ("difficultyReason", "difficultyText", "settledByScanner", "describeClassified"):
        body = _named_function(text, name)
        assert "innerHTML" not in body and "insertAdjacentHTML" not in body
    assert "innerHTML" not in text


def test_the_estimate_note_says_how_often_a_second_model_agrees() -> None:
    text = (WEBSITE / "index.js").read_text(encoding="utf-8")
    start = text.index("const MODEL_ESTIMATE_NOTE =")
    note = text[start : text.index(";\n", start)]
    assert "The scanner settles no difficulty for this line." in note
    assert "made with no" in note and "definition to work from" in note
    assert "ESTIMATES_SHARED" in note
    assert 'const ESTIMATES_SHARED = "4 of the 13";' in text
