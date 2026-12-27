"""The signer answer on the Auditor page, and the stored sample results behind it (#163)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from pipeline import sample_scans
from pipeline.sample_scans import (
    DEFAULT_OUTPUT,
    SAMPLES_DIR,
    SampleScansError,
    build_sample_scans,
    load_sample_scans,
    main,
    render_sample_scans,
    sample_names,
    scan_sample,
    write_sample_scans,
)
from scanner.web import WEB_WINDOW_SIZE, scan_to_json
from schemas.audit_schema import (
    MAX_SIGNER_NOTE_CHARS,
    MigrationDifficulty,
    SignerSupport,
    UsageCategory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
REGENERATE = "run: python -m pipeline.sample_scans"

ONE_FILE_ANSWERS = [
    SignerSupport.KEY_ONLY,
    SignerSupport.CONTRACT_ONLY,
    SignerSupport.KEY_OR_CONTRACT,
    SignerSupport.CONTRACT_FIXED_LENGTH,
    SignerSupport.CALLERS_UNKNOWN,
    SignerSupport.CALLEE_DECIDES,
    SignerSupport.NOT_APPLICABLE,
]
"""The answers a scan of one file can give. The page explains each of them."""

KEY_ONLY_SOURCE = """\
pragma solidity ^0.8.20;
contract Vault {
    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""


def _script() -> str:
    return (WEBSITE / "auditor.js").read_text(encoding="utf-8")


def _page() -> str:
    return " ".join((WEBSITE / "auditor.html").read_text(encoding="utf-8").split())


def _function(text: str, name: str) -> str:
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start)]


def _labels() -> dict[str, str]:
    script = _script()
    start = script.index("const SIGNER_LABELS = {")
    body = script[start : script.index("\n};\n", start)]
    return dict(re.findall(r'^  ([A-Z_]+): "([^"]+)",$', body, re.MULTILINE))


# --- The stored results of the samples ------------------------------------------------------------


def test_stored_results_are_what_the_scanner_gives_now() -> None:
    fresh = build_sample_scans()
    assert load_sample_scans() == fresh, REGENERATE
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_sample_scans(fresh), REGENERATE


def test_stored_results_are_out_of_step_when_a_sample_changes(tmp_path: Path) -> None:
    """The check above can fail: another source gives another file."""
    for name in sample_names():
        (tmp_path / name).write_text(
            (SAMPLES_DIR / name).read_text(encoding="utf-8"), encoding="utf-8"
        )
    assert build_sample_scans(tmp_path) == load_sample_scans()
    (tmp_path / "ERC20.sol").write_text(KEY_ONLY_SOURCE, encoding="utf-8")
    changed = build_sample_scans(tmp_path)
    assert changed != load_sample_scans()
    (finding,) = changed["ERC20.sol"].findings
    assert finding.signer_support == SignerSupport.KEY_ONLY


def test_stored_result_of_each_sample_is_what_the_page_gets_by_scanning_it() -> None:
    """A visitor who presses Scan on a sample sees the answers the stored result showed."""
    stored = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    assert sorted(stored) == sample_names()
    shared = ("line_number", "matched_pattern", "sink_line", "context_window")
    for name in sample_names():
        source = (SAMPLES_DIR / name).read_text(encoding="utf-8")
        scanned = json.loads(scan_to_json(source, name))
        assert scanned["ok"] is True
        findings = stored[name]["findings"]
        assert len(findings) == len(scanned["findings"])
        for kept, live in zip(findings, scanned["findings"], strict=True):
            for key in (*shared, "signer_support", "signer_note"):
                assert kept[key] == live[key], (name, key)
            assert kept["file_path"] == f"website/samples/{name}"
            assert kept["usage_category"] == UsageCategory.OTHER.value
            assert kept["migration_difficulty"] == MigrationDifficulty.UNKNOWN.value


def test_every_stored_finding_has_an_answer_and_a_reason() -> None:
    answers: set[SignerSupport] = set()
    for report in load_sample_scans().values():
        for finding in report.findings:
            assert finding.signer_support != SignerSupport.NOT_ASSESSED
            assert 0 < len(finding.signer_note) <= MAX_SIGNER_NOTE_CHARS
            answers.add(finding.signer_support)
    # The samples show a visitor more than one answer before anything is pasted.
    assert answers == {
        SignerSupport.KEY_ONLY,
        SignerSupport.KEY_OR_CONTRACT,
        SignerSupport.CALLERS_UNKNOWN,
        SignerSupport.NOT_APPLICABLE,
    }


def test_stored_file_holds_no_local_path() -> None:
    stored = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    assert str(REPO_ROOT) not in stored
    assert "/Users/" not in stored
    assert "/home/" not in stored
    assert stored.endswith("}\n")
    assert stored.isascii()


def test_sample_is_scanned_with_the_window_the_page_uses(tmp_path: Path) -> None:
    lines = ["// filler"] * 40
    lines[20] = "contract C { function f(bytes32 h) external pure { ecrecover(h, 27, h, h); } }"
    path = tmp_path / "Long.sol"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (finding,) = scan_sample(path, "shown/Long.sol").findings
    assert finding.file_path == "shown/Long.sol"
    assert finding.line_number == 21
    assert len(finding.context_window.splitlines()) == 2 * WEB_WINDOW_SIZE + 1


def test_sample_is_scanned_alone_without_the_files_it_imports(tmp_path: Path) -> None:
    (tmp_path / "Lib.sol").write_text("address constant PRECOMPILE = address(0x05);\n", "utf-8")
    path = tmp_path / "User.sol"
    path.write_text(
        'import "./Lib.sol";\n'
        'contract C { function f() external { PRECOMPILE.staticcall(""); } }\n',
        encoding="utf-8",
    )
    assert scan_sample(path, "User.sol").findings == []


def test_samples_are_the_solidity_files_of_the_folder_in_order(tmp_path: Path) -> None:
    for name in ("b.sol", "A.sol", "notes.txt", "c.SOL.bak"):
        (tmp_path / name).write_text("contract C {}\n", encoding="utf-8")
    (tmp_path / "folder.sol").mkdir()
    assert sample_names(tmp_path) == ["A.sol", "b.sol"]
    scans = build_sample_scans(tmp_path, shown_under="here")
    assert list(scans) == ["A.sol", "b.sol"]
    assert all(report.findings == [] for report in scans.values())


def test_folder_that_is_missing_or_holds_no_sample_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SampleScansError, match="is not a directory"):
        sample_names(tmp_path / "absent")
    with pytest.raises(SampleScansError, match="holds no Solidity file"):
        sample_names(tmp_path)
    (tmp_path / "file").write_text("x", encoding="utf-8")
    with pytest.raises(SampleScansError, match="is not a directory"):
        build_sample_scans(tmp_path / "file")


def test_sample_that_is_not_text_is_refused_without_repeating_it(tmp_path: Path) -> None:
    path = tmp_path / "Bad.sol"
    path.write_bytes(b"contract C {} \xff\xfe secret")
    with pytest.raises(SampleScansError, match="could not read") as caught:
        scan_sample(path, "Bad.sol")
    assert "secret" not in str(caught.value)
    with pytest.raises(SampleScansError, match="could not read"):
        scan_sample(tmp_path / "absent.sol", "absent.sol")


def test_stored_file_round_trips(tmp_path: Path) -> None:
    scans = build_sample_scans()
    path = tmp_path / "nested" / "sample_scans.json"
    write_sample_scans(scans, path)
    assert load_sample_scans(path) == scans
    assert path.read_text(encoding="utf-8") == DEFAULT_OUTPUT.read_text(encoding="utf-8")
    assert render_sample_scans(load_sample_scans(path)) == render_sample_scans(scans)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{",
        "[]",
        "null",
        '{"A.sol": []}',
        '{"A.sol": {"findings": {}}}',
        '{"A.sol": {"findings": [], "summary": "", "extra": 1}}',
        '{"A.sol": {"findings": [{"file_path": "A.sol"}], "summary": ""}}',
    ],
)
def test_file_that_is_not_a_set_of_sample_scans_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "sample_scans.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SampleScansError, match="is not a set of sample scans"):
        load_sample_scans(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("signer_support", "MAYBE"),
        ("signer_support", "key_only"),
        ("signer_note", "n" * (MAX_SIGNER_NOTE_CHARS + 1)),
        ("unknown", 1),
    ],
)
def test_stored_finding_that_breaks_the_report_schema_is_refused(
    tmp_path: Path, field: str, value: object
) -> None:
    stored = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    stored["Safe.sol"]["findings"][0][field] = value
    path = tmp_path / "sample_scans.json"
    path.write_text(json.dumps(stored), encoding="utf-8")
    with pytest.raises(SampleScansError, match="is not a set of sample scans"):
        load_sample_scans(path)


def test_stored_finding_without_the_signer_fields_reads_as_not_assessed(tmp_path: Path) -> None:
    """A file written before the fields existed still loads, and says nothing was assessed."""
    stored = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    first = stored["Safe.sol"]["findings"][0]
    del first["signer_support"], first["signer_note"]
    path = tmp_path / "sample_scans.json"
    path.write_text(json.dumps(stored), encoding="utf-8")
    finding = load_sample_scans(path)["Safe.sol"].findings[0]
    assert (finding.signer_support, finding.signer_note) == (SignerSupport.NOT_ASSESSED, "")
    assert load_sample_scans(path) != load_sample_scans()


def test_missing_stored_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(SampleScansError, match="could not read"):
        load_sample_scans(tmp_path / "absent.json")


def test_command_writes_the_file_and_counts_what_it_holds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "out.json"
    assert main(["--output", str(path)]) == 0
    assert path.read_text(encoding="utf-8") == DEFAULT_OUTPUT.read_text(encoding="utf-8")
    scans = load_sample_scans()
    findings = sum(len(report.findings) for report in scans.values())
    out = capsys.readouterr().out
    assert f"Wrote {path}" in out
    assert f"  {len(scans)} samples, {findings} findings" in out
    assert (len(scans), findings) == (14, 23)


def test_command_reports_a_folder_it_cannot_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "out.json"
    assert main(["--output", str(path), "--samples", str(tmp_path)]) == 1
    assert "sample scans not written: " in capsys.readouterr().out
    assert not path.exists()


def test_stored_file_and_samples_are_where_the_page_fetches_them() -> None:
    assert DEFAULT_OUTPUT == WEBSITE / "data" / "sample_scans.json"
    assert SAMPLES_DIR == WEBSITE / "samples"
    assert sample_scans.ROOT == REPO_ROOT
    script = _script()
    assert 'const STORED_SCANS_URL = "data/sample_scans.json";' in script
    assert "fetch(`samples/${encodeURIComponent(name)}`)" in script
    page = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    assert sorted(re.findall(r'<option value="([^"]+)"', page)) == sample_names()


# --- The script reads the answer without trusting it ----------------------------------------------


def test_script_has_a_label_for_every_answer_in_the_scanner_s_order() -> None:
    labels = _labels()
    assert list(labels) == [answer.value for answer in SignerSupport]
    assert len(set(labels.values())) == len(labels)
    assert all(label[0].isupper() and label.strip() == label for label in labels.values())
    assert labels["KEY_ONLY"] == "Key only"
    assert labels["NOT_ASSESSED"] == "Not assessed"


def test_script_cuts_a_note_to_the_length_the_report_schema_allows() -> None:
    assert f"const MAX_SIGNER_NOTE_CHARS = {MAX_SIGNER_NOTE_CHARS};" in _script()


def test_script_reads_an_answer_only_when_it_is_one_of_the_scanner_s() -> None:
    body = _function(_script(), "signerOf")
    assert 'const given = item && typeof item === "object" ? item : {};' in body
    known = (
        'typeof given.signer_support === "string" && '
        "Object.hasOwn(SIGNER_LABELS, given.signer_support);"
    )
    assert known in " ".join(body.split())
    assert 'signer_support: known ? given.signer_support : "NOT_ASSESSED",' in body
    note = (
        'typeof given.signer_note === "string" '
        '? given.signer_note.slice(0, MAX_SIGNER_NOTE_CHARS) : "",'
    )
    assert note in " ".join(body.split())
    # A key every object has, such as "constructor", is not an answer: the lookup asks
    # for an own key, and the labels are never indexed with a value that was not checked.
    assert "SIGNER_LABELS[given" not in _script()
    assert "SIGNER_LABELS[finding" not in _script()
    assert "SIGNER_LABELS[item" not in _script()


def test_script_keeps_the_answer_from_the_scanner_and_from_a_stored_result() -> None:
    script = _script()
    outcome = _function(script, "readOutcome")
    assert "      ...signerOf(item),\n" in outcome
    # The page no longer gives a finding a usage or a difficulty of its own to show (#206).
    assert "usage_category:" not in outcome
    assert "migration_difficulty:" not in outcome
    # A stored result does not pass through readOutcome, so the table reads each finding again.
    render = _function(script, "renderFindings")
    assert "const signer = signerOf(finding);" in render
    # readOutcome, the table, the summary, and three in settling a difficulty and wording it.
    assert script.count("signerOf(") == 6
    assert "const support = signerOf(finding).signer_support;" in _function(script, "settledFor")


def test_script_shows_the_answer_in_the_table_and_in_the_detail() -> None:
    render = _function(_script(), "renderFindings")
    read = render.index("const signer = signerOf(finding);")
    steps = [
        'tag.className = "signer";',
        "tag.dataset.signer = signer.signer_support;",
        "tag.textContent = SIGNER_LABELS[signer.signer_support];",
        "accepts.append(tag);",
        "tr.append(line, primitive, pattern, accepts);",
        'document.querySelector("#d-primitive").textContent = String(finding.primitive_type);',
        'document.querySelector("#d-signer").textContent = SIGNER_LABELS[signer.signer_support];',
        'document.querySelector("#d-signer-note").textContent = signer.signer_note;',
    ]
    places = [render.index(step) for step in steps]
    assert places == sorted(places)
    assert read < places[0]


def test_script_writes_no_value_of_a_scan_as_markup() -> None:
    script = _script()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script
    # The one attribute given a value from a scan holds an answer that was checked.
    assert re.findall(r"\.dataset\.([a-z]+) = ([^;]+);", script) == [
        ("signer", "signer.signer_support")
    ]
    assert re.findall(r'setAttribute\("([a-z-]+)"', script) == ["aria-selected"] * 3
    assert ".className = " in script
    assert re.findall(r"\.className = ([^;]+);", script) == ['"num"', '"signer"']


def test_script_counts_the_answers_of_the_findings_that_check_a_signer() -> None:
    script = _script()
    summary = _function(script, "signerSummary")
    assert "const answer = signerOf(finding).signer_support;" in summary
    assert 'if (answer !== "NOT_APPLICABLE") counts.set(' in summary
    assert "Object.keys(SIGNER_LABELS)" in summary
    assert "SIGNER_LABELS[answer].toLowerCase()" in summary
    assert 'return parts.length === 0 ? "" : `Signers accepted: ${parts.join(" · ")}.`;' in summary
    show = _function(script, "showSignerSummary")
    assert "summary.textContent = signerSummary(findings);" in show
    assert 'summary.hidden = summary.textContent === "";' in show
    # The line is cleared with the table, and set again before a result with no findings returns.
    assert "showSignerSummary([]);" in _function(script, "clearFindings")
    render = _function(script, "renderFindings")
    assert render.index("showSignerSummary(findings);") < render.index("findings.length === 0")


# --- The page -------------------------------------------------------------------------------------


def test_page_has_a_column_and_a_place_in_the_detail_for_the_answer() -> None:
    page = _page()
    table = page[page.index('<table class="audit-table">') : page.index("</table>")]
    assert re.findall(r'<th[^>]*scope="col"[^>]*>([^<]+)</th>', table) == [
        "Line",
        "Primitive",
        "Pattern",
        "Signer",
    ]
    assert '<p class="note signer-summary" id="signer-summary" hidden></p>' in page
    detail = page[page.index('id="detail"') : page.index('<pre id="d-context">')]
    assert re.findall(r"<dt>([^<]+)</dt> <dd([^>]*)>", detail) == [
        ("File", ' id="d-file"'),
        ("Line", ' id="d-line"'),
        ("Primitive", ' id="d-primitive"'),
        ("Signer", ' id="d-signer"'),
        ("Why", ' class="prose" id="d-signer-note"'),
        ("Usage", ' id="d-usage"'),
        ("Migration", ' id="d-mig"'),
        ("Migration set by", ' class="prose" id="d-mig-by"'),
    ]
    for element_id in ("signer-summary", "d-primitive", "d-signer", "d-signer-note"):
        assert page.count(f'id="{element_id}"') == 1
        assert f'"#{element_id}"' in _script()


def test_page_explains_each_answer_a_scan_of_one_file_can_give() -> None:
    page = _page()
    key = page[
        page.index('<div class="signer-key">') : page.index("</section>", page.index("signer-key"))
    ]
    labels = _labels()
    explained = re.findall(r"<li><strong>([^<]+)</strong>: ", key)
    assert explained == [labels[answer.value] for answer in ONE_FILE_ANSWERS]
    assert "The page scans one file, so a call into another file is not followed." in key
    assert "Select a finding to read why it got its answer." in key
    assert "a contract account cannot be the signer" in key
    link = "https://github.com/skwaters/solidity-pqc-auditor/blob/main/README.md#which-signers-a-check-accepts"
    assert f'<a href="{link}">' in key
    assert "\n### Which signers a check accepts\n" in (REPO_ROOT / "README.md").read_text("utf-8")


def test_answers_the_page_does_not_explain_are_those_one_file_cannot_give() -> None:
    """``NOT_REACHED`` needs a deployed contract's sources, and the scanner always assesses."""
    assert set(SignerSupport) - set(ONE_FILE_ANSWERS) == {
        SignerSupport.NOT_REACHED,
        SignerSupport.NOT_ASSESSED,
    }
    for report in load_sample_scans().values():
        assert {finding.signer_support for finding in report.findings} <= set(ONE_FILE_ANSWERS)
    scanned = json.loads(scan_to_json(KEY_ONLY_SOURCE))
    assert [finding["signer_support"] for finding in scanned["findings"]] == ["KEY_ONLY"]


def test_styles_mark_each_answer_and_keep_it_in_view_on_a_narrow_screen() -> None:
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    marked = re.findall(r'\.signer\[data-signer="([A-Z_]+)"\]', css)
    assert sorted(marked) == sorted(answer.value for answer in SignerSupport)
    assert ".signer {\n  display: inline-block;" in css
    assert "white-space: nowrap;" in css[css.index(".signer {") : css.index(".signer[data-signer")]
    warned = css[css.index('.signer[data-signer="KEY_ONLY"] {') :]
    assert "color: var(--warn);" in warned[: warned.index("}")]
    # An answer that reads as "contract" and settles high is marked like key only.
    assert '.signer[data-signer="CONTRACT_FIXED_LENGTH"],\n.signer[data-signer="KEY_ONLY"] {' in css
    narrow = css[css.index("  .audit-table th:nth-child(2),") - 40 :]
    assert (
        narrow.startswith("\n@media (max-width: 700px) {")
        or "@media (max-width: 700px) {" in narrow[:40]
    )
    assert "  .audit-table td:nth-child(2) {\n    display: none;\n  }\n}" in narrow
    # The column hidden there is the primitive, which the detail then gives.
    assert css.count(".audit-table") == 2


def test_readme_says_how_to_rebuild_the_stored_results() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "python -m pipeline.sample_scans\n" in readme
    assert "`website/data/sample_scans.json`" in readme
    assert "A signer answer is shown only when it is one of the scanner's nine values." in readme
    assert len(SignerSupport) == 9
    assert "shown as callers unknown" in readme
