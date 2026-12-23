"""Full-mode classification uses tools, notes, investigation, and retrieval."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from corpus.index import scan_corpus, write_findings_index
from llm.classifier import ClassificationError, ModelRouterConfig
from llm.full_classifier import (
    classify_sink_with_tools_and_citations,
    classify_sinks_for_full_mode,
    is_ambiguous_finding,
    load_retrieval_index,
)
from llm.guidance import GUIDANCE_PROMPT_OPENING
from pipeline.audit import AuditMode, PipelineError, run_audit
from pipeline.cli import run_cli
from scanner.citation_guardrails import CitationGuardrailError
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import (
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
)
from tests.reason_answers import is_reason_prompt, reason_json

REPO_ROOT = Path(__file__).resolve().parents[1]
ECDSA_PATH = REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol"
SEED = REPO_ROOT / "corpus" / "seed_manifest.json"


GUIDANCE_JSON = json.dumps(
    {
        "migration_guidance": (
            "Signers move to an account contract that is asked through ERC-1271, on another scheme."
        )
    }
)


class ScriptedClient:
    """Deterministic mock LLM client for full-mode context tests."""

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


def test_full_mode_attaches_notes_and_keeps_citations() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    client = ScriptedClient([_valid_llm_json() for _ in sinks])
    report = run_audit(ECDSA_PATH, mode=AuditMode.FULL, client=client, index_path=None)
    assert report.finding_count == len(sinks)
    for finding, sink in zip(report.findings, sinks, strict=True):
        assert finding.line_number == int(sink["line_number"])
        assert finding.sink_line == str(sink["sink_line"])
        assert finding.context_window == str(sink["context_window"])
        assert finding.notes_attached is True
        assert "note-ecrecover-auth" in finding.reference_note_ids
        assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK


def test_full_mode_retrieves_similar_stored_findings(tmp_path: Path) -> None:
    index_path = tmp_path / "index.json"
    write_findings_index(scan_corpus(SEED), index_path)
    sinks = scan_solidity_file(str(ECDSA_PATH))
    client = ScriptedClient([_valid_llm_json() for _ in sinks])
    report = run_audit(
        ECDSA_PATH,
        mode=AuditMode.FULL,
        client=client,
        index_path=index_path,
    )
    assert report.findings
    assert report.findings[0].similar_finding_ids
    stored_ids = {
        finding.finding_id for entry in scan_corpus(SEED).entries for finding in entry.findings
    }
    assert set(report.findings[0].similar_finding_ids) <= stored_ids
    assert report.findings[0].line_number == int(sinks[0]["line_number"])


def test_ambiguous_full_mode_uses_investigation() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    responses: list[str] = []
    for _ in sinks:
        responses.append(_valid_llm_json(usage_category="OTHER", migration_difficulty="UNKNOWN"))
        responses.append(
            _valid_llm_json(
                usage_category="AUTH_SIGNER_CHECK",
                migration_difficulty="HIGH",
            )
        )
    client = ScriptedClient(responses)
    report = run_audit(ECDSA_PATH, mode=AuditMode.FULL, client=client)
    assert all(
        finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK for finding in report.findings
    )
    # The file's one finding is a library line with no caller in the file, so the
    # scanner settles its difficulty and the investigation's HIGH does not replace it.
    assert [finding.signer_support for finding in report.findings] == [
        SignerSupport.CALLERS_UNKNOWN
    ]
    assert all(
        finding.migration_difficulty is MigrationDifficulty.UNKNOWN for finding in report.findings
    )
    assert len(client.calls) == 2 * len(sinks)
    assert all(
        finding.line_number == int(sink["line_number"])
        for finding, sink in zip(report.findings, sinks, strict=True)
    )


def test_failed_investigation_keeps_citation_valid_classification() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    responses: list[str] = []
    for _ in sinks:
        responses.append(_valid_llm_json(usage_category="OTHER", migration_difficulty="UNKNOWN"))
        responses.append("not-json")
    client = ScriptedClient(responses)
    report = run_audit(ECDSA_PATH, mode=AuditMode.FULL, client=client)
    assert all(finding.usage_category is UsageCategory.OTHER for finding in report.findings)
    assert all(
        finding.migration_difficulty is MigrationDifficulty.UNKNOWN for finding in report.findings
    )
    assert all(
        finding.sink_line == str(sink["sink_line"])
        for finding, sink in zip(report.findings, sinks, strict=True)
    )


def test_tool_request_is_executed_before_classification() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    responses = [
        json.dumps({"tool": "enclosing_function", "arguments": {}}),
        _valid_llm_json(),
    ]
    # Remaining sinks, if any, classify directly.
    responses.extend(_valid_llm_json() for _ in sinks[1:])
    client = ScriptedClient(responses)
    report = run_audit(ECDSA_PATH, mode=AuditMode.FULL, client=client)
    assert report.findings[0].usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert any("tool_results:" in prompt for _model, prompt in client.calls)


def test_negative_tool_limit_raises() -> None:
    sink = scan_solidity_file(str(ECDSA_PATH))[0]
    source = ECDSA_PATH.read_text(encoding="utf-8")
    client = ScriptedClient([_valid_llm_json()])
    with pytest.raises(ValueError, match="max_tool_calls"):
        classify_sink_with_tools_and_citations(
            sink,
            client,
            source_text=source,
            max_tool_calls=-1,
        )


def test_zero_citation_attempts_raises() -> None:
    sink = scan_solidity_file(str(ECDSA_PATH))[0]
    source = ECDSA_PATH.read_text(encoding="utf-8")
    client = ScriptedClient([_valid_llm_json()])
    with pytest.raises(ValueError, match="max_citation_attempts"):
        classify_sink_with_tools_and_citations(
            sink,
            client,
            source_text=source,
            max_citation_attempts=0,
        )


def test_missing_explicit_index_raises(tmp_path: Path) -> None:
    client = ScriptedClient([_valid_llm_json()])
    with pytest.raises(PipelineError, match="does not exist"):
        run_audit(
            ECDSA_PATH,
            mode=AuditMode.FULL,
            client=client,
            index_path=tmp_path / "missing-index.json",
        )


def test_load_retrieval_index_missing_explicit_path(tmp_path: Path) -> None:
    from corpus.index import CorpusError

    with pytest.raises(CorpusError, match="does not exist"):
        load_retrieval_index(tmp_path / "absent.json")


def test_ambiguous_helper_detects_other_and_unknown() -> None:
    finding = CryptographicFinding(
        file_path="Auth.sol",
        line_number=1,
        primitive_type=PrimitiveType.ECRECOVER,
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.MEDIUM,
        matched_pattern="ecrecover",
        sink_line="ecrecover",
        context_window="ecrecover",
    )
    assert is_ambiguous_finding(finding) is True
    classified = finding.model_copy(
        update={
            "usage_category": UsageCategory.AUTH_SIGNER_CHECK,
            "migration_difficulty": MigrationDifficulty.LOW,
        }
    )
    assert is_ambiguous_finding(classified) is False


def test_cli_full_accepts_index_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    index_path = tmp_path / "index.json"
    write_findings_index(scan_corpus(SEED), index_path)
    sinks = scan_solidity_file(str(ECDSA_PATH))
    client = ScriptedClient([_valid_llm_json() for _ in sinks])
    monkeypatch.setattr("pipeline.audit.resolve_llm_client", lambda _client=None: client)
    code = run_cli([str(ECDSA_PATH), "--mode", "full", "--index", str(index_path)])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["similar_finding_ids"]
    assert payload["findings"][0]["notes_attached"] is True


def test_citation_failure_exhaustion_raises() -> None:
    sink = dict(scan_solidity_file(str(ECDSA_PATH))[0])
    sink["sink_line"] = "this line is not the source citation"
    source = ECDSA_PATH.read_text(encoding="utf-8")
    client = ScriptedClient([_valid_llm_json(), _valid_llm_json()])
    with pytest.raises((CitationGuardrailError, ClassificationError)):
        classify_sink_with_tools_and_citations(
            sink,
            client,
            source_text=source,
            max_citation_attempts=2,
        )


def test_full_mode_writes_guidance_with_the_reasoning_model_of_the_router_it_is_given() -> None:
    sinks = scan_solidity_file(str(ECDSA_PATH))
    client = ScriptedClient([_valid_llm_json() for _ in sinks])
    router = ModelRouterConfig(fast_model="small-model", reasoning_model="large-model")
    report = classify_sinks_for_full_mode(
        [{**sink, "file_path": str(ECDSA_PATH)} for sink in sinks], client, router=router
    )
    assert report.finding_count == len(sinks) == len(client.guidance_calls)
    assert {model for model, _ in client.guidance_calls} == {"large-model"}
