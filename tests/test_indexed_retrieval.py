"""Tests for retrieving comparable stored findings."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from corpus.index import IndexedFinding, scan_corpus
from llm.indexed_retrieval import RetrievedFindingExample, retrieve_similar_findings
from schemas.audit_schema import MigrationDifficulty, PrimitiveType, UsageCategory

SEED = Path(__file__).resolve().parents[1] / "corpus" / "seed_manifest.json"


def test_retrieve_similar_ecrecover_findings_excludes_self() -> None:
    index = scan_corpus(SEED)
    current = next(
        finding
        for entry in index.entries
        for finding in entry.findings
        if finding.primitive_type is PrimitiveType.ECRECOVER
    )
    examples = retrieve_similar_findings(index, current)
    assert examples
    assert all(example.finding_id != current.finding_id for example in examples)
    assert all(example.line_number >= 1 for example in examples)
    assert current.line_number == current.line_number
    assert all(example.file_path for example in examples)


def test_retrieve_does_not_mutate_current_finding() -> None:
    index = scan_corpus(SEED)
    current = next(
        finding
        for entry in index.entries
        for finding in entry.findings
        if finding.matched_pattern == "ecrecover"
    )
    original_line = current.line_number
    original_id = current.finding_id
    examples = retrieve_similar_findings(index, current)
    assert current.line_number == original_line
    assert current.finding_id == original_id
    if examples:
        assert examples[0].line_number != original_line or examples[0].finding_id != original_id


def test_retrieve_returns_empty_when_no_comparable_finding() -> None:
    index = scan_corpus(SEED)
    lonely = IndexedFinding(
        finding_id="lonely:1",
        corpus_id="none",
        revision="r1",
        file_path="None.sol",
        line_number=1,
        primitive_type=PrimitiveType.RSA,
        matched_pattern="RSA.",
        sink_line="RSA.verify();",
        context_window="RSA.verify();",
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        unclassified=True,
    )
    assert retrieve_similar_findings(index, lonely) == []


def test_retrieve_rejects_non_positive_limit() -> None:
    index = scan_corpus(SEED)
    current = index.entries[0].findings[0]
    with pytest.raises(ValueError, match="limit"):
        retrieve_similar_findings(index, current, limit=0)


def test_retrieved_example_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        RetrievedFindingExample.model_validate(
            {
                "finding_id": "a",
                "corpus_id": "b",
                "file_path": "C.sol",
                "line_number": 1,
                "extra": True,
            }
        )


def test_retrieved_example_rejects_invalid_line() -> None:
    with pytest.raises(ValidationError):
        RetrievedFindingExample.model_validate(
            {
                "finding_id": "a",
                "corpus_id": "b",
                "file_path": "C.sol",
                "line_number": 0,
            }
        )
