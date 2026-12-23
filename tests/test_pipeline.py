"""Unit tests for the audit pipeline orchestrator and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from llm.classifier import ClassificationError, map_matched_pattern_to_primitive
from llm.guidance import GUIDANCE_PROMPT_OPENING, GuidanceError
from llm.reference_notes import notes_for_finding
from pipeline.audit import (
    AuditMode,
    PipelineError,
    build_scan_only_report,
    run_audit,
    run_path_audit,
    run_source_audit,
    sink_to_scan_only_finding,
)
from pipeline.cli import run_cli
from scanner.limits import (
    MAX_FILE_NAME_CHARS,
    MAX_SOURCE_CHARS,
    MAX_UNTRUSTED_CONTEXT_CHARS,
    MAX_UNTRUSTED_FINDINGS,
    MAX_WINDOW_SIZE,
)
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import (
    AuditReport,
    MigrationDifficulty,
    SignerSupport,
    UsageCategory,
    settled_difficulty,
)
from tests.reason_answers import is_reason_prompt, reason_json

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN_DIR = REPO_ROOT / "evals" / "golden_dataset"
ECDSA_PATH = GOLDEN_DIR / "ECDSA.sol"
SAFE_PATH = GOLDEN_DIR / "Safe.sol"
ERC20_PATH = GOLDEN_DIR / "ERC20.sol"


GUIDANCE_JSON = json.dumps(
    {
        "migration_guidance": (
            "Signers move to an account contract that is asked through ERC-1271, on another scheme."
        )
    }
)


class ScriptedClient:
    """Deterministic mock LLM client for pipeline tests."""

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []
        self.guidance_calls: list[tuple[str, str]] = []
        self.reason_calls: list[tuple[str, str]] = []

    def complete(self, prompt: str, *, model: str) -> str:
        # The guidance step and the reason step each ask once for each classified finding.
        # Their prompts are kept apart, so the scripted responses stay the classification
        # calls.
        if prompt.startswith(GUIDANCE_PROMPT_OPENING):
            self.guidance_calls.append((model, prompt))
            return GUIDANCE_JSON
        if is_reason_prompt(prompt):
            self.reason_calls.append((model, prompt))
            return reason_json(prompt)
        self.calls.append((model, prompt))
        if not self.responses:
            raise AssertionError("ScriptedClient has no responses left")
        return self.responses.pop(0)


def _valid_llm_json(**overrides: object) -> str:
    payload: dict[str, object] = {
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "rationale": "Recovers an EOA signer.",
        "migration_guidance": "Migrate to a PQ-safe verifier.",
    }
    payload.update(overrides)
    return json.dumps(payload)


def test_sink_to_scan_only_finding_uses_placeholder_semantics() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    assert sinks
    finding = sink_to_scan_only_finding(sinks[0])
    expected_primitive = map_matched_pattern_to_primitive(str(sinks[0]["matched_pattern"]))
    assert finding.primitive_type is expected_primitive
    assert finding.usage_category is UsageCategory.OTHER
    assert finding.migration_difficulty is MigrationDifficulty.UNKNOWN
    assert finding.rationale == ""
    assert finding.migration_guidance == ""
    assert finding.line_number == int(sinks[0]["line_number"])
    assert finding.sink_line == str(sinks[0]["sink_line"])


def test_build_scan_only_report_round_trips_json() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    report = build_scan_only_report(sinks)
    restored = AuditReport.model_validate_json(report.model_dump_json())
    assert restored == report
    assert "scan-only" in restored.summary
    assert restored.finding_count == len(sinks)


def test_run_audit_scan_only_on_golden_ecdsa() -> None:
    report = run_audit(ECDSA_PATH, mode=AuditMode.SCAN_ONLY)
    assert report.finding_count >= 1
    assert all(f.usage_category is UsageCategory.OTHER for f in report.findings)
    assert all(f.migration_difficulty is MigrationDifficulty.UNKNOWN for f in report.findings)


def test_run_audit_scan_only_control_has_zero_findings() -> None:
    report = run_audit(ERC20_PATH, mode="scan-only")
    assert report.findings == []
    assert report.finding_count == 0


def test_run_audit_rejects_missing_path(tmp_path: Path) -> None:
    missing = tmp_path / "Missing.sol"
    with pytest.raises(PipelineError, match="does not exist"):
        run_audit(missing, mode=AuditMode.SCAN_ONLY)


def test_run_audit_rejects_non_sol_file(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("ecrecover", encoding="utf-8")
    with pytest.raises(PipelineError, match="expected a .sol file"):
        run_audit(path, mode=AuditMode.SCAN_ONLY)


def test_run_audit_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(PipelineError, match="not a file"):
        run_audit(tmp_path, mode=AuditMode.SCAN_ONLY)


def test_run_path_audit_directory_merges_findings() -> None:
    report = run_path_audit(GOLDEN_DIR, mode=AuditMode.SCAN_ONLY)
    assert report.finding_count >= 1
    assert "audited" in report.summary
    assert any(finding.file_path.endswith("ECDSA.sol") for finding in report.findings)
    # Control fixture should contribute zero findings but still be audited.
    assert "file(s)" in report.summary


def test_run_path_audit_skips_ignored_dirs(tmp_path: Path) -> None:
    real = tmp_path / "src" / "Auth.sol"
    real.parent.mkdir(parents=True)
    real.write_text(
        "contract Auth { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) "
        "public pure returns (address) { return ecrecover(h, v, r, s); } }\n",
        encoding="utf-8",
    )
    ignored = tmp_path / "node_modules" / "dep" / "ECDSA.sol"
    ignored.parent.mkdir(parents=True)
    ignored.write_text(
        "contract Dep { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) "
        "public pure returns (address) { return ecrecover(h, v, r, s); } }\n",
        encoding="utf-8",
    )
    report = run_path_audit(tmp_path, mode=AuditMode.SCAN_ONLY)
    assert report.finding_count == 1
    assert report.findings[0].file_path.endswith("Auth.sol")


def test_run_path_audit_empty_dir(tmp_path: Path) -> None:
    report = run_path_audit(tmp_path, mode=AuditMode.SCAN_ONLY)
    assert report.findings == []
    assert "no Solidity files" in report.summary


def test_run_source_audit_scan_only() -> None:
    source = (
        "contract Auth {\n"
        "  function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure "
        "returns (address) { return ecrecover(h, v, r, s); }\n"
        "}\n"
    )
    report = run_source_audit(source, file_name="Auth.sol", mode=AuditMode.SCAN_ONLY)
    assert report.finding_count == 1
    assert report.findings[0].matched_pattern == "ecrecover"
    assert report.findings[0].file_path.endswith("Auth.sol")


def _source_importing(constants: Path) -> str:
    """Solidity text whose relative import reaches ``constants`` from any directory."""
    climb = "../" * 40
    return (
        f'import "./{climb}{constants.as_posix().lstrip("/")}";\n'
        "contract A {\n"
        "    function f(bytes memory input) external view returns (bool ok) {\n"
        "        (ok, ) = MODEXP.staticcall(input);\n"
        "    }\n"
        "}\n"
    )


def test_run_audit_follows_relative_imports_of_a_file_on_disk(tmp_path: Path) -> None:
    constants = tmp_path / "lib" / "Constants.sol"
    constants.parent.mkdir()
    constants.write_text("address constant MODEXP = address(0x05);\n", encoding="utf-8")
    contract = tmp_path / "src" / "A.sol"
    contract.parent.mkdir()
    contract.write_text(_source_importing(constants), encoding="utf-8")

    report = run_audit(contract, mode=AuditMode.SCAN_ONLY)
    assert [finding.primitive_type.value for finding in report.findings] == ["MODEXP_PRECOMPILE"]
    assert [finding.line_number for finding in report.findings] == [4]
    assert run_audit(contract, mode=AuditMode.SCAN_ONLY, follow_imports=False).findings == []


def test_run_source_audit_does_not_read_files_named_by_imports(tmp_path: Path) -> None:
    """Pasted text has no project around it, so its imports must not reach local files."""
    constants = tmp_path / "Constants.sol"
    constants.write_text("address constant MODEXP = address(0x05);\n", encoding="utf-8")
    source = _source_importing(constants)

    report = run_source_audit(source, file_name="A.sol", mode=AuditMode.SCAN_ONLY)
    assert report.findings == []


def test_run_source_audit_rejects_empty() -> None:
    with pytest.raises(PipelineError, match="source is empty"):
        run_source_audit("   ", mode=AuditMode.SCAN_ONLY)


def test_run_audit_full_with_mocked_client() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    client = ScriptedClient([_valid_llm_json() for _ in sinks])
    report = run_audit(ECDSA_PATH, mode=AuditMode.FULL, client=client)
    assert report.finding_count == len(sinks)
    assert all(f.usage_category is UsageCategory.AUTH_SIGNER_CHECK for f in report.findings)
    # The model says MEDIUM. Where the scanner settles the difficulty, its value stands.
    assert [f.migration_difficulty for f in report.findings] == [
        settled_difficulty(f.signer_support) or MigrationDifficulty.MEDIUM for f in report.findings
    ]
    assert [f.signer_support for f in report.findings] == [SignerSupport.CALLERS_UNKNOWN]
    assert report.findings[0].migration_difficulty is MigrationDifficulty.UNKNOWN
    # A settled UNKNOWN is not investigated, so there is one call for each finding.
    assert len(client.calls) == len(sinks)
    # Citations must remain scanner-faithful after guarded classification.
    for finding, sink in zip(report.findings, sinks, strict=True):
        assert finding.line_number == int(sink["line_number"])
        assert finding.sink_line == str(sink["sink_line"])


def test_full_mode_writes_each_finding_s_guidance_in_a_call_of_its_own() -> None:
    sinks = scan_solidity_file(str(SAFE_PATH))
    assert len(sinks) >= 3
    client = ScriptedClient([_valid_llm_json(migration_guidance="Replace the check.")] * 40)
    report = run_audit(SAFE_PATH, mode=AuditMode.FULL, client=client)
    # One guidance call for each finding, to the reasoning model, after its classification.
    assert len(client.guidance_calls) == report.finding_count == len(sinks)
    assert {model for model, _ in client.guidance_calls} == {"gpt-4o"}
    wrote = json.loads(GUIDANCE_JSON)["migration_guidance"]
    for finding, (_, prompt) in zip(report.findings, client.guidance_calls, strict=True):
        # The classification call's guidance is replaced, and is not shown to the step.
        assert finding.migration_guidance == wrote
        assert "Replace the check." not in prompt
        assert f"`{finding.matched_pattern}` on line {finding.line_number}." in prompt
        assert finding.context_window in prompt
        expected = notes_for_finding(
            finding.primitive_type, finding.usage_category, finding.signer_support
        )
        assert finding.reference_note_ids == [note.note_id for note in expected]
        assert finding.notes_attached is True
        assert all(note.text in prompt for note in expected)
    # What the scanner settled is stated to the step as fact.
    low = [f for f in report.findings if f.migration_difficulty is MigrationDifficulty.LOW]
    assert low and all(settled_difficulty(f.signer_support) for f in low)
    assert sum("No. This code does not have to change." in p for _, p in client.guidance_calls) == (
        len(low)
    )


def test_full_mode_fails_when_no_guidance_is_accepted() -> None:
    class Contradicts(ScriptedClient):
        def complete(self, prompt: str, *, model: str) -> str:
            if prompt.startswith(GUIDANCE_PROMPT_OPENING):
                self.guidance_calls.append((model, prompt))
                return json.dumps(
                    {"migration_guidance": "This code has to change. Replace the whole check now."}
                )
            return super().complete(prompt, model=model)

    client = Contradicts([_valid_llm_json()] * 40)
    # Safe.sol's first finding accepts a contract signer, so the scanner settles LOW.
    with pytest.raises(GuidanceError, match="it says this code has to change, and it does not"):
        run_audit(SAFE_PATH, mode=AuditMode.FULL, client=client)
    assert len(client.guidance_calls) == 3


def test_cli_full_reports_guidance_that_was_not_accepted(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class NoGuidance(ScriptedClient):
        def complete(self, prompt: str, *, model: str) -> str:
            if prompt.startswith(GUIDANCE_PROMPT_OPENING):
                return "not json"
            return super().complete(prompt, model=model)

    client = NoGuidance([_valid_llm_json()] * 40)
    monkeypatch.setattr("pipeline.audit.resolve_llm_client", lambda _client=None: client)
    assert run_cli([str(ECDSA_PATH), "--mode", "full"]) == 3
    captured = capsys.readouterr()
    assert "classification failed: no acceptable guidance after 3 attempts" in captured.err
    assert captured.out == ""


def test_scan_only_asks_for_no_guidance() -> None:
    report = run_audit(SAFE_PATH, mode=AuditMode.SCAN_ONLY)
    assert report.finding_count >= 3
    assert all(finding.migration_guidance == "" for finding in report.findings)


def test_run_audit_full_without_client_requires_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    with pytest.raises(ClassificationError, match="missing API key"):
        run_audit(ECDSA_PATH, mode=AuditMode.FULL, client=None)


def test_cli_scan_only_prints_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = run_cli([str(ECDSA_PATH), "--mode", "scan-only"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert "findings" in payload
    assert payload["findings"]
    AuditReport.model_validate(payload)


def test_cli_scan_only_writes_out_file(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    code = run_cli([str(ERC20_PATH), "--mode", "scan-only", "--out", str(out)])
    assert code == 0
    assert out.is_file()
    report = AuditReport.model_validate_json(out.read_text(encoding="utf-8"))
    assert report.findings == []


def test_cli_rejects_missing_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    missing = tmp_path / "NoSuch.sol"
    code = run_cli([str(missing), "--mode", "scan-only"])
    assert code == 2
    err = capsys.readouterr().err
    assert "does not exist" in err


def test_cli_full_uses_guarded_classification(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    client = ScriptedClient([_valid_llm_json() for _ in sinks])
    monkeypatch.setattr(
        "pipeline.audit.resolve_llm_client",
        lambda _client=None: client,
    )
    code = run_cli([str(ECDSA_PATH), "--mode", "full"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    report = AuditReport.model_validate(payload)
    assert report.finding_count == len(sinks)
    assert all(f.usage_category is UsageCategory.AUTH_SIGNER_CHECK for f in report.findings)
    assert len(client.calls) == len(sinks)


def test_cli_full_missing_api_key_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    code = run_cli([str(ECDSA_PATH), "--mode", "full"])
    assert code == 3
    assert "classification failed" in capsys.readouterr().err


def test_cli_directory_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = run_cli([str(GOLDEN_DIR), "--mode", "scan-only", "--format", "json"])
    assert code == 0
    report = AuditReport.model_validate_json(capsys.readouterr().out)
    assert report.finding_count >= 1


def test_cli_directory_markdown(tmp_path: Path) -> None:
    out = tmp_path / "report.md"
    code = run_cli(
        [str(GOLDEN_DIR), "--mode", "scan-only", "--format", "markdown", "--out", str(out)]
    )
    assert code == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Solidity PQC Audit Report")
    assert "**Finding count:**" in text
    assert "ECRECOVER" in text or "ECDSA" in text


# --- Limits on pasted source ---------------------------------------------------------

_SINK_LINE = "ecrecover(h, v, r, s);\n"


def _source_of(length: int) -> str:
    """Source with one sink, padded with spaces to exactly ``length`` characters."""
    return _SINK_LINE + " " * (length - len(_SINK_LINE))


def test_run_source_audit_accepts_source_at_the_size_limit() -> None:
    source = _source_of(MAX_SOURCE_CHARS)
    assert len(source) == MAX_SOURCE_CHARS
    assert run_source_audit(source, window_size=0).finding_count == 1


@pytest.mark.parametrize("extra", [1, 1_000])
def test_run_source_audit_rejects_source_past_the_size_limit(extra: int) -> None:
    with pytest.raises(PipelineError, match="source is longer than"):
        run_source_audit(_source_of(MAX_SOURCE_CHARS + extra))


@pytest.mark.parametrize("window_size", [0, 1, MAX_WINDOW_SIZE])
def test_run_source_audit_accepts_window_size_within_the_limit(window_size: int) -> None:
    assert run_source_audit(_SINK_LINE, window_size=window_size).finding_count == 1


@pytest.mark.parametrize("window_size", [-1, -100, MAX_WINDOW_SIZE + 1, 10**9])
def test_run_source_audit_rejects_window_size_outside_the_limit(window_size: int) -> None:
    with pytest.raises(PipelineError, match="window_size must be between"):
        run_source_audit(_SINK_LINE, window_size=window_size)


def test_run_source_audit_accepts_file_name_at_the_length_limit() -> None:
    file_name = "A" * (MAX_FILE_NAME_CHARS - len(".sol")) + ".sol"
    report = run_source_audit(_SINK_LINE, file_name=file_name)
    assert report.findings[0].file_path.endswith(file_name)


@pytest.mark.parametrize("extra", [1, 10_000])
def test_run_source_audit_rejects_file_name_past_the_length_limit(extra: int) -> None:
    file_name = "A" * (MAX_FILE_NAME_CHARS + extra - len(".sol")) + ".sol"
    with pytest.raises(PipelineError, match="file_name is longer than"):
        run_source_audit(_SINK_LINE, file_name=file_name)


def test_run_source_audit_accepts_findings_at_the_limit() -> None:
    report = run_source_audit(_SINK_LINE * MAX_UNTRUSTED_FINDINGS, window_size=0)
    assert report.finding_count == MAX_UNTRUSTED_FINDINGS


def test_run_source_audit_rejects_findings_past_the_limit() -> None:
    with pytest.raises(PipelineError, match="too large to report"):
        run_source_audit(_SINK_LINE * (MAX_UNTRUSTED_FINDINGS + 1), window_size=0)


def test_run_source_audit_rejects_a_report_that_quotes_too_much_source() -> None:
    """A small source must not be able to ask for a report hundreds of times its size."""
    line = "ecrecover(h, v, r, s); // " + "x" * 600 + "\n"
    source = line * 100
    assert len(source) < MAX_SOURCE_CHARS // 10
    # Each finding quotes up to 100 lines of about 630 characters, 100 times over.
    assert 100 * len(source) > MAX_UNTRUSTED_CONTEXT_CHARS
    with pytest.raises(PipelineError, match="too large to report"):
        run_source_audit(source, window_size=MAX_WINDOW_SIZE)
    assert run_source_audit(source, window_size=15).finding_count == 100


def test_run_audit_has_no_report_limit_for_a_file_on_disk(tmp_path: Path) -> None:
    contract = tmp_path / "Many.sol"
    contract.write_text(_SINK_LINE * (MAX_UNTRUSTED_FINDINGS + 1), encoding="utf-8")
    report = run_audit(contract, mode=AuditMode.SCAN_ONLY, window_size=0)
    assert report.finding_count == MAX_UNTRUSTED_FINDINGS + 1


@pytest.mark.parametrize(("allowed", "refused"), [(3, False), (2, True), (0, True)])
def test_run_audit_applies_a_findings_limit_when_given(
    allowed: int, refused: bool, tmp_path: Path
) -> None:
    contract = tmp_path / "Three.sol"
    contract.write_text(_SINK_LINE * 3, encoding="utf-8")
    if refused:
        with pytest.raises(PipelineError, match=f"more than {allowed} findings"):
            run_audit(contract, max_findings=allowed)
    else:
        assert run_audit(contract, max_findings=allowed).finding_count == 3


def test_run_audit_applies_a_context_limit_when_given(tmp_path: Path) -> None:
    contract = tmp_path / "Three.sol"
    contract.write_text(_SINK_LINE * 3, encoding="utf-8")
    quoted = sum(
        len(finding.sink_line) + len(finding.context_window)
        for finding in run_audit(contract).findings
    )
    assert run_audit(contract, max_context_chars=quoted).finding_count == 3
    with pytest.raises(PipelineError, match="characters of source"):
        run_audit(contract, max_context_chars=quoted - 1)
