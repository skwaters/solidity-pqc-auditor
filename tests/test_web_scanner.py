"""The scanner as the website runs it: from text, as JSON, shipped as a bundle."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from llm.classifier import map_matched_pattern_to_primitive
from pipeline import web_scanner
from pipeline.web_scanner import (
    ScannerBundle,
    WebScannerError,
    build_bundle,
    bundle_files,
    bundled_modules,
    files_digest,
    imported_modules,
    load_bundle,
    pattern_kinds,
    render_bundle,
    write_bundle,
)
from scanner import web
from scanner.limits import (
    MAX_FILE_NAME_CHARS,
    MAX_UNTRUSTED_CONTEXT_CHARS,
    MAX_UNTRUSTED_FINDINGS,
    ScanLimitError,
)
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source, scanner_patterns
from scanner.web import DEFAULT_FILE_NAME, WEB_MAX_SOURCE_CHARS, WEB_WINDOW_SIZE, scan_to_json

REPO_ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = REPO_ROOT / "website" / "data" / "scanner_bundle.json"
SAMPLES = sorted((REPO_ROOT / "website" / "samples").glob("*.sol"))
SINK = "ecrecover(h, v, r, s);\n"


def _tracked_solidity_files() -> list[Path]:
    listed = subprocess.run(
        ["git", "ls-files", "*.sol"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    )
    return [REPO_ROOT / line for line in listed.stdout.splitlines() if line]


# --- scan_solidity_source ------------------------------------------------------------


def test_source_scan_agrees_with_file_scan_on_every_solidity_file_in_the_repository() -> None:
    files = _tracked_solidity_files()
    assert len(files) >= 100
    findings = 0
    for path in files:
        from_file = scan_solidity_file(str(path), follow_imports=False)
        text = path.read_bytes().decode("utf-8")
        from_text = scan_solidity_source(text, file_path=str(path))
        assert from_text == from_file, path
        findings += len(from_text)
    assert findings >= 150


@pytest.mark.parametrize("line_end", ["\n", "\r\n", "\r"])
def test_source_scan_reads_line_ends_as_a_file_read_does(line_end: str, tmp_path: Path) -> None:
    text = line_end.join(["contract A {", "  // note", "  " + SINK.strip(), "}", ""])
    path = tmp_path / "A.sol"
    path.write_bytes(text.encode("utf-8"))
    from_text = scan_solidity_source(text, file_path=str(path))
    assert from_text == scan_solidity_file(str(path))
    assert [finding["line_number"] for finding in from_text] == [3]
    assert "\r" not in str(from_text[0]["context_window"])


def test_source_scan_reports_the_given_file_path() -> None:
    assert scan_solidity_source(SINK)[0]["file_path"] == "source.sol"
    assert scan_solidity_source(SINK, file_path="Named.sol")[0]["file_path"] == "Named.sol"


def test_source_scan_does_not_follow_imports(tmp_path: Path) -> None:
    constants = tmp_path / "Constants.sol"
    constants.write_text("address constant MODEXP = address(0x05);\n", encoding="utf-8")
    source = (
        'import "./Constants.sol";\n'
        "contract A { function f(bytes memory x) external { MODEXP.staticcall(x); } }\n"
    )
    contract = tmp_path / "A.sol"
    contract.write_text(source, encoding="utf-8")
    assert len(scan_solidity_file(str(contract))) == 1
    assert scan_solidity_source(source, file_path=str(contract)) == []


def test_source_scan_uses_imported_declarations_when_given() -> None:
    source = "contract A { function f(bytes memory x) external { MODEXP.staticcall(x); } }\n"
    assert scan_solidity_source(source) == []
    found = scan_solidity_source(
        source, imported_declarations="address constant MODEXP = address(0x05);\n"
    )
    assert [finding["matched_pattern"] for finding in found] == ["0x05"]


@pytest.mark.parametrize("window_size", [0, 1, 15])
def test_source_scan_window_size(window_size: int) -> None:
    source = "".join(f"// line {number}\n" for number in range(1, 21)) + SINK + "// after\n" * 20
    (finding,) = scan_solidity_source(source, window_size=window_size)
    assert str(finding["context_window"]).count("\n") == 2 * window_size + 1


def test_source_scan_applies_report_limits() -> None:
    assert len(scan_solidity_source(SINK * 3, max_findings=3)) == 3
    with pytest.raises(ScanLimitError, match="more than 2 findings"):
        scan_solidity_source(SINK * 3, max_findings=2)
    with pytest.raises(ScanLimitError, match="characters of source"):
        scan_solidity_source(SINK * 3, max_context_chars=10)


def test_empty_source_has_no_findings() -> None:
    assert scan_solidity_source("") == []


# --- scan_to_json --------------------------------------------------------------------


def _outcome(source: object, file_name: object = DEFAULT_FILE_NAME) -> dict[str, object]:
    text = scan_to_json(source, file_name)
    assert isinstance(text, str)
    assert text.isascii()
    outcome = json.loads(text)
    assert isinstance(outcome, dict)
    return outcome


def test_scan_to_json_reports_findings() -> None:
    outcome = _outcome("contract A {\n  function f() public {\n    " + SINK + "  }\n}\n", "A.sol")
    assert outcome["ok"] is True
    (finding,) = outcome["findings"]  # type: ignore[misc]
    assert finding == {
        "file_path": "A.sol",
        "line_number": 3,
        "matched_pattern": "ecrecover",
        "sink_line": "    ecrecover(h, v, r, s);",
        "context_window": (
            "contract A {\n  function f() public {\n    ecrecover(h, v, r, s);\n  }\n}\n"
        ),
        "signer_support": "KEY_ONLY",
        "signer_note": (
            "Recovers the signer of a secp256k1 signature. Function f reaches this line and "
            "no ERC-1271 check: a contract account cannot be the signer this line recovers."
        ),
        "signer_order": "NOT_READ",
        "expected_signer": "NOT_READ",
        "signature_form": "NOT_READ",
        "key_check_note": "",
        "key_check_call": "",
    }


def test_scan_to_json_reports_no_findings_for_a_clean_source() -> None:
    assert _outcome("contract A {}\n") == {"ok": True, "findings": []}


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda path: path.name)
def test_scan_to_json_agrees_with_the_file_scan_on_each_website_sample(sample: Path) -> None:
    expected = scan_solidity_file(str(sample), window_size=WEB_WINDOW_SIZE, follow_imports=False)
    outcome = _outcome(sample.read_text(encoding="utf-8"), sample.name)
    assert outcome["ok"] is True
    assert outcome["findings"] == [{**finding, "file_path": sample.name} for finding in expected]


def test_website_samples_are_present() -> None:
    assert len(SAMPLES) >= 11


@pytest.mark.parametrize(
    "source", [None, 7, 1.5, b"contract A {}", ["contract A {}"], {}, object()]
)
def test_scan_to_json_refuses_source_that_is_not_text(source: object) -> None:
    assert _outcome(source) == {"ok": False, "error": "The source must be text."}


@pytest.mark.parametrize("source", ["", " ", "\n\n\t  \r\n"])
def test_scan_to_json_refuses_empty_source(source: str) -> None:
    assert _outcome(source) == {"ok": False, "error": "Paste Solidity source before scanning."}


def test_scan_to_json_accepts_source_at_the_size_limit() -> None:
    source = SINK + " " * (WEB_MAX_SOURCE_CHARS - len(SINK))
    assert len(source) == WEB_MAX_SOURCE_CHARS
    outcome = _outcome(source)
    assert outcome["ok"] is True
    assert len(outcome["findings"]) == 1  # type: ignore[arg-type]


@pytest.mark.parametrize("extra", [1, 100_000])
def test_scan_to_json_refuses_source_past_the_size_limit(extra: int) -> None:
    outcome = _outcome(SINK + " " * (WEB_MAX_SOURCE_CHARS - len(SINK) + extra))
    assert outcome == {"ok": False, "error": "The source is longer than 300,000 characters."}


def test_scan_to_json_lists_findings_up_to_the_limit() -> None:
    outcome = _outcome(SINK * MAX_UNTRUSTED_FINDINGS)
    assert outcome["ok"] is True
    assert len(outcome["findings"]) == MAX_UNTRUSTED_FINDINGS  # type: ignore[arg-type]


def test_scan_to_json_refuses_findings_past_the_limit() -> None:
    outcome = _outcome(SINK * (MAX_UNTRUSTED_FINDINGS + 1))
    assert outcome["ok"] is False
    assert "too large to show" in str(outcome["error"])
    assert "500 findings" in str(outcome["error"])
    assert "5,000,000 characters" in str(outcome["error"])


def test_scan_to_json_refuses_a_report_that_quotes_too_much_source() -> None:
    line = "ecrecover(h, v, r, s); // " + "x" * 2_000 + "\n"
    source = line * 140
    assert len(source) < WEB_MAX_SOURCE_CHARS
    assert 140 * (2 * WEB_WINDOW_SIZE + 1) * len(line) > MAX_UNTRUSTED_CONTEXT_CHARS
    outcome = _outcome(source)
    assert outcome["ok"] is False
    assert "too large to show" in str(outcome["error"])


@pytest.mark.parametrize(
    "file_name",
    ["A.sol", "My Contract (v2).sol", "été.sol", "a" * MAX_FILE_NAME_CHARS, "no-suffix"],
)
def test_scan_to_json_keeps_a_usable_file_name(file_name: str) -> None:
    outcome = _outcome(SINK, file_name)
    assert outcome["findings"][0]["file_path"] == file_name  # type: ignore[index]


@pytest.mark.parametrize(
    "file_name",
    [
        "",
        "a" * (MAX_FILE_NAME_CHARS + 1),
        "a\nb.sol",
        "a\x00b.sol",
        "a\x1b[2Jb.sol",
        "a‮b.sol",
        "a\ud800b.sol",
        None,
        7,
        b"A.sol",
        ["A.sol"],
    ],
)
def test_scan_to_json_replaces_an_unusable_file_name(file_name: object) -> None:
    outcome = _outcome(SINK, file_name)
    assert outcome["findings"][0]["file_path"] == DEFAULT_FILE_NAME  # type: ignore[index]


def test_scan_to_json_file_name_defaults_when_omitted() -> None:
    outcome = json.loads(scan_to_json(SINK))
    assert outcome["findings"][0]["file_path"] == "pasted.sol"


@pytest.mark.parametrize(
    "source",
    [
        "contract A { function f() public { ecrecover(h, v, r, s); } } \ud800",
        "\udfff\ud800" + SINK,
        SINK + "\x00\x01\x02",
        SINK + "﻿  \x85",
        "\U0001f600" + SINK,
    ],
)
def test_scan_to_json_handles_unusual_characters(source: str) -> None:
    """A JavaScript string can hold unpaired surrogates; the answer must still be JSON."""
    outcome = _outcome(source)
    assert outcome["ok"] is True
    assert len(outcome["findings"]) == 1  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "error", [RuntimeError("boom"), RecursionError(), MemoryError(), KeyError("k")]
)
def test_scan_to_json_never_raises(error: Exception, monkeypatch: pytest.MonkeyPatch) -> None:
    def failing(*args: object, **kwargs: object) -> list[dict[str, str | int]]:
        raise error

    monkeypatch.setattr(web, "scan_solidity_source", failing)
    outcome = _outcome(SINK)
    assert outcome == {"ok": False, "error": "The scanner could not read this source."}
    assert "boom" not in scan_to_json(SINK)


def test_scan_to_json_scans_with_the_limits_for_untrusted_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    def recording(source: str, **kwargs: object) -> list[dict[str, str | int]]:
        seen.update(kwargs)
        return []

    monkeypatch.setattr(web, "scan_solidity_source", recording)
    assert _outcome(SINK, "A.sol") == {"ok": True, "findings": []}
    assert seen == {
        "file_path": "A.sol",
        "window_size": WEB_WINDOW_SIZE,
        "max_findings": MAX_UNTRUSTED_FINDINGS,
        "max_context_chars": MAX_UNTRUSTED_CONTEXT_CHARS,
    }


# --- The bundle ------------------------------------------------------------------------


def test_published_bundle_matches_the_scanner_source() -> None:
    """Run ``python -m pipeline.web_scanner`` after changing anything under src/scanner/."""
    assert BUNDLE_PATH.read_text(encoding="utf-8") == render_bundle(build_bundle())
    assert load_bundle(BUNDLE_PATH) == build_bundle()


def test_bundle_holds_the_entry_module_and_what_it_imports() -> None:
    bundle = build_bundle()
    assert bundle.entry_module == "scanner.web"
    assert bundle.entry_function == "scan_to_json"
    assert callable(getattr(web, bundle.entry_function))
    assert set(bundle.files) >= {
        "scanner/__init__.py",
        "scanner/web.py",
        "scanner/sink_scanner.py",
        "scanner/limits.py",
        "scanner/brackets.py",
        "scanner/lexer.py",
    }
    for path, text in bundle.files.items():
        assert text == (REPO_ROOT / "src" / path).read_text(encoding="utf-8")


def test_bundle_leaves_out_modules_the_page_does_not_run() -> None:
    assert "scanner/citation_guardrails.py" not in build_bundle().files
    assert all(path.startswith("scanner/") for path in build_bundle().files)


def test_bundle_states_the_limits_the_entry_point_applies() -> None:
    bundle = build_bundle()
    assert bundle.max_source_chars == WEB_MAX_SOURCE_CHARS
    assert bundle.max_findings == MAX_UNTRUSTED_FINDINGS


def test_bundle_names_the_kind_of_every_pattern_label() -> None:
    kinds = build_bundle().kinds
    assert set(kinds) == set(scanner_patterns())
    assert kinds == pattern_kinds()
    for pattern, kind in kinds.items():
        assert kind == map_matched_pattern_to_primitive(pattern).value


def test_bundle_digest_covers_paths_and_contents() -> None:
    files = {"scanner/a.py": "x = 1\n", "scanner/b.py": "y = 2\n"}
    digest = files_digest(files)
    assert len(digest) == 64
    assert files_digest(dict(reversed(list(files.items())))) == digest
    assert files_digest({**files, "scanner/a.py": "x = 2\n"}) != digest
    assert files_digest({"scanner/c.py": "x = 1\n", "scanner/b.py": "y = 2\n"}) != digest
    assert build_bundle().sha256 == files_digest(build_bundle().files)


def test_bundle_round_trips_through_json(tmp_path: Path) -> None:
    bundle = build_bundle()
    assert ScannerBundle.model_validate_json(bundle.model_dump_json()) == bundle
    path = tmp_path / "nested" / "bundle.json"
    write_bundle(bundle, path)
    assert load_bundle(path) == bundle


def test_bundle_runs_with_the_standard_library_alone(tmp_path: Path) -> None:
    """Unpack the bundle and run it as the browser does, with no installed packages."""
    bundle = load_bundle(BUNDLE_PATH)
    for path, text in bundle.files.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    sample = REPO_ROOT / "website" / "samples" / "Safe.sol"
    program = (
        "import sys\n"
        f"sys.path.insert(0, {str(tmp_path)!r})\n"
        f"from {bundle.entry_module} import {bundle.entry_function}\n"
        f"source = open({str(sample)!r}, encoding='utf-8').read()\n"
        f"sys.stdout.write({bundle.entry_function}(source, 'Safe.sol'))\n"
        "assert 'pydantic' not in sys.modules\n"
    )
    # -I and -S: no environment, no user site and no site-packages.
    ran = subprocess.run(
        [sys.executable, "-I", "-S", "-c", program],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
        timeout=60,
    )
    assert ran.returncode == 0, ran.stderr
    assert json.loads(ran.stdout) == json.loads(
        scan_to_json(sample.read_text(encoding="utf-8"), "Safe.sol")
    )
    assert len(json.loads(ran.stdout)["findings"]) == 3


def _valid_bundle_fields() -> dict[str, object]:
    files = {"scanner/__init__.py": "", "scanner/web.py": "x = 1\n"}
    return {
        "entry_module": "scanner.web",
        "entry_function": "scan_to_json",
        "max_source_chars": 10,
        "max_findings": 5,
        "kinds": {"ecrecover": "ECRECOVER"},
        "files": files,
        "sha256": files_digest(files),
    }


def test_bundle_model_accepts_valid_fields() -> None:
    assert ScannerBundle.model_validate(_valid_bundle_fields()).max_findings == 5


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("entry_module", ""),
        ("entry_module", None),
        ("entry_function", ""),
        ("max_source_chars", 0),
        ("max_source_chars", -1),
        ("max_source_chars", "many"),
        ("max_findings", 0),
        ("max_findings", -5),
        ("max_findings", None),
        ("kinds", {}),
        ("kinds", None),
        ("kinds", {"ecrecover": 1}),
        ("files", {}),
        ("files", None),
        ("files", {"scanner/web.py": 1}),
        ("sha256", ""),
        ("sha256", "abc"),
        ("sha256", "G" * 64),
        ("sha256", "A" * 64),
        ("sha256", "a" * 65),
    ],
)
def test_bundle_model_rejects_bad_fields(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        ScannerBundle.model_validate({**_valid_bundle_fields(), field: value})


@pytest.mark.parametrize("field", sorted(_valid_bundle_fields()))
def test_bundle_model_requires_every_field(field: str) -> None:
    fields = _valid_bundle_fields()
    del fields[field]
    with pytest.raises(ValidationError):
        ScannerBundle.model_validate(fields)


def test_bundle_model_forbids_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        ScannerBundle.model_validate({**_valid_bundle_fields(), "extra": 1})


def test_load_bundle_rejects_files_that_do_not_match_the_digest(tmp_path: Path) -> None:
    fields = _valid_bundle_fields()
    fields["files"] = {"scanner/__init__.py": "", "scanner/web.py": "x = 2\n"}
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(fields), encoding="utf-8")
    with pytest.raises(WebScannerError, match="does not match its own digest"):
        load_bundle(path)


@pytest.mark.parametrize("content", ["", "not json", "[]", "{}", '{"files": {}}'])
def test_load_bundle_rejects_a_file_that_is_not_a_bundle(content: str, tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(WebScannerError, match="is not a scanner bundle"):
        load_bundle(path)


def test_load_bundle_rejects_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(WebScannerError, match="could not read"):
        load_bundle(tmp_path / "absent.json")


# --- What may be bundled -----------------------------------------------------------------


def _package(root: Path, modules: dict[str, str]) -> Path:
    package = root / "scanner"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    for name, text in modules.items():
        (package / f"{name}.py").write_text(text, encoding="utf-8")
    return root


def test_imported_modules_lists_absolute_imports() -> None:
    source = (
        "import re\nimport os.path as p\nfrom scanner.limits import X\nfrom json import dumps\n"
    )
    assert imported_modules(source) == {"re", "os.path", "scanner.limits", "json"}


def test_imported_modules_sees_imports_inside_functions() -> None:
    assert imported_modules("def f():\n    import pydantic\n") == {"pydantic"}


@pytest.mark.parametrize("source", ["from . import limits\n", "from .limits import X\n"])
def test_relative_imports_cannot_be_bundled(source: str) -> None:
    with pytest.raises(WebScannerError, match="relative imports"):
        imported_modules(source)


def test_bundled_modules_follow_scanner_imports(tmp_path: Path) -> None:
    root = _package(
        tmp_path,
        {
            "web": "import json\nfrom scanner.a import x\n",
            "a": "import re\nimport scanner.b\n",
            "b": "from scanner import a\n",
            "unused": "import re\n",
        },
    )
    assert bundled_modules("scanner.web", root) == ["scanner.a", "scanner.b", "scanner.web"]
    assert sorted(bundle_files("scanner.web", root)) == [
        "scanner/__init__.py",
        "scanner/a.py",
        "scanner/b.py",
        "scanner/web.py",
    ]


@pytest.mark.parametrize("third_party", ["pydantic", "openai", "llm.classifier", "schemas", "yaml"])
def test_module_importing_outside_the_standard_library_cannot_be_bundled(
    third_party: str, tmp_path: Path
) -> None:
    root = _package(
        tmp_path, {"web": "from scanner.a import x\n", "a": f"import {third_party}\nx = 1\n"}
    )
    with pytest.raises(WebScannerError, match="not in the standard library"):
        bundled_modules("scanner.web", root)


def test_missing_scanner_module_cannot_be_bundled(tmp_path: Path) -> None:
    root = _package(tmp_path, {"web": "from scanner.absent import x\n"})
    with pytest.raises(WebScannerError, match="scanner.absent has no file"):
        bundled_modules("scanner.web", root)


def test_missing_package_marker_cannot_be_bundled(tmp_path: Path) -> None:
    root = _package(tmp_path, {"web": "import re\n"})
    (root / "scanner" / "__init__.py").unlink()
    with pytest.raises(WebScannerError, match="is missing"):
        bundle_files("scanner.web", root)


def test_real_scanner_modules_import_only_the_standard_library() -> None:
    modules = bundled_modules()
    assert "scanner.web" in modules
    assert "scanner.citation_guardrails" not in modules
    for module in modules:
        path = web_scanner.module_path(module)
        for imported in imported_modules(path.read_text(encoding="utf-8")):
            top_level = imported.split(".")[0]
            assert top_level == "scanner" or top_level in sys.stdlib_module_names, (
                module,
                imported,
            )


def test_main_writes_the_bundle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "bundle.json"
    assert web_scanner.main(["--output", str(output)]) == 0
    assert output.read_text(encoding="utf-8") == BUNDLE_PATH.read_text(encoding="utf-8")
    assert f"{len(build_bundle().files)} files" in capsys.readouterr().out
