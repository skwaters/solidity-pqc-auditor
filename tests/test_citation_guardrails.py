"""Unit tests for deterministic citation guardrails and retry behavior."""

from __future__ import annotations

from pathlib import Path

import pytest

from llm.classifier import map_matched_pattern_to_primitive
from llm.guarded_classifier import classify_sink_with_guardrails
from scanner.citation_guardrails import (
    CitationGuardrailError,
    retry_until_citations_valid,
    validate_finding_against_source,
)
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import (
    CryptographicFinding,
    MigrationDifficulty,
    UsageCategory,
)


def _finding_from_sink(sink: dict[str, str | int], **overrides: object) -> CryptographicFinding:
    matched = str(sink["matched_pattern"])
    payload = {
        "file_path": str(sink["file_path"]),
        "line_number": int(sink["line_number"]),
        "primitive_type": map_matched_pattern_to_primitive(matched),
        "usage_category": UsageCategory.AUTH_SIGNER_CHECK,
        "migration_difficulty": MigrationDifficulty.MEDIUM,
        "matched_pattern": matched,
        "sink_line": str(sink["sink_line"]),
        "context_window": str(sink["context_window"]),
        "rationale": "test",
        "migration_guidance": "test",
    }
    payload.update(overrides)
    return CryptographicFinding.model_validate(payload)


def _ecdsa_sink_and_source(repo_root: Path) -> tuple[dict[str, str | int], str]:
    path = repo_root / "evals" / "golden_dataset" / "ECDSA.sol"
    sinks = scan_solidity_file(str(path))
    assert sinks, "expected ECDSA.sol to contain at least one sink"
    return sinks[0], path.read_text(encoding="utf-8")


def test_validate_finding_accepts_scanner_citations() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, source = _ecdsa_sink_and_source(repo_root)
    finding = _finding_from_sink(sink)
    result = validate_finding_against_source(finding, source)
    assert result.is_valid
    assert result.errors == ()


def test_validate_finding_rejects_wrong_line_number() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, source = _ecdsa_sink_and_source(repo_root)
    finding = _finding_from_sink(sink, line_number=1)
    result = validate_finding_against_source(finding, source)
    assert not result.is_valid
    assert any("sink_line does not match" in error for error in result.errors)


def test_validate_finding_rejects_wrong_snippet() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, source = _ecdsa_sink_and_source(repo_root)
    finding = _finding_from_sink(sink, sink_line="return 1;")
    result = validate_finding_against_source(finding, source)
    assert not result.is_valid
    assert any("verbatim" in error for error in result.errors)


def test_validate_finding_rejects_out_of_range_line() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, source = _ecdsa_sink_and_source(repo_root)
    finding = _finding_from_sink(sink, line_number=10_000)
    result = validate_finding_against_source(finding, source)
    assert not result.is_valid
    assert any("out of range" in error for error in result.errors)


def test_retry_until_citations_valid_retries_then_succeeds() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, source = _ecdsa_sink_and_source(repo_root)
    good = _finding_from_sink(sink)
    bad = _finding_from_sink(sink, sink_line="nope")
    calls = {"n": 0}

    def produce(attempt: int, previous_error: str | None) -> CryptographicFinding:
        calls["n"] += 1
        if attempt == 0:
            assert previous_error is None
            return bad
        assert previous_error is not None
        return good

    finding = retry_until_citations_valid(produce, source, max_attempts=3)
    assert finding == good
    assert calls["n"] == 2


def test_retry_until_citations_valid_raises_after_exhaustion() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, source = _ecdsa_sink_and_source(repo_root)
    bad = _finding_from_sink(sink, sink_line="nope")

    def produce(attempt: int, previous_error: str | None) -> CryptographicFinding:
        _ = attempt, previous_error
        return bad

    with pytest.raises(CitationGuardrailError, match="failed after 2 attempts"):
        retry_until_citations_valid(produce, source, max_attempts=2)


def test_classify_sink_with_guardrails_accepts_valid_classification() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    sink, _source = _ecdsa_sink_and_source(repo_root)

    class _Client:
        def complete(self, prompt: str, *, model: str) -> str:
            _ = prompt, model
            return (
                '{"usage_category":"AUTH_SIGNER_CHECK","migration_difficulty":"MEDIUM",'
                '"rationale":"signer check","migration_guidance":"migrate"}'
            )

    finding = classify_sink_with_guardrails(sink, _Client(), max_citation_attempts=2)
    assert finding.matched_pattern == "ecrecover"
    assert finding.line_number == int(sink["line_number"])


def test_citation_guardrails_module_has_no_llm_imports() -> None:
    import scanner.citation_guardrails as guardrails

    source = Path(guardrails.__file__).read_text(encoding="utf-8")
    for package in ("openai", "anthropic", "litellm", "langchain"):
        assert f"import {package}" not in source
        assert f"from {package}" not in source
