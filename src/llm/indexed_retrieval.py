"""Retrieve similar stored findings as supporting context."""

from __future__ import annotations

from pydantic import Field

from corpus.index import FindingsIndex, IndexedFinding
from schemas.audit_schema import StrictAuditModel, UsageCategory

DEFAULT_RETRIEVAL_LIMIT = 5


class RetrievedFindingExample(StrictAuditModel):
    """A stored finding cited as an example, with its own identity."""

    finding_id: str = Field(..., min_length=1)
    corpus_id: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    line_number: int = Field(..., ge=1)


def retrieve_similar_findings(
    index: FindingsIndex,
    current: IndexedFinding,
    *,
    limit: int = DEFAULT_RETRIEVAL_LIMIT,
) -> list[RetrievedFindingExample]:
    """Return comparable stored findings, excluding the current finding."""
    if limit < 1:
        raise ValueError("limit must be >= 1")

    matches: list[RetrievedFindingExample] = []
    classified = current.usage_category is not UsageCategory.OTHER or not current.unclassified
    for entry in index.entries:
        for finding in entry.findings:
            if finding.finding_id == current.finding_id:
                continue
            if finding.primitive_type is not current.primitive_type:
                continue
            if classified and finding.usage_category is not current.usage_category:
                continue
            matches.append(
                RetrievedFindingExample(
                    finding_id=finding.finding_id,
                    corpus_id=finding.corpus_id,
                    file_path=finding.file_path,
                    line_number=finding.line_number,
                )
            )
            if len(matches) >= limit:
                return matches
    return matches
