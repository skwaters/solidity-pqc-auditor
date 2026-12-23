"""Full-mode classification with tools, notes, investigation, and retrieval."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from llm.classifier import (
    ClassificationError,
    ClassifierConfig,
    LLMCompletionClient,
    ModelRouterConfig,
    SinkMatch,
)
from llm.guidance import with_guidance
from llm.investigation import InvestigationError, investigate_sink
from llm.reason import with_reason
from llm.reference_notes import attach_reference_notes, retrieve_reference_notes
from llm.tool_classifier import classify_sink_with_tools
from scanner.citation_guardrails import (
    CitationGuardrailError,
    load_source_text,
    validate_finding_against_source,
)
from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    UsageCategory,
    settled_difficulty,
)

if TYPE_CHECKING:
    from corpus.index import FindingsIndex

DEFAULT_INDEX_PATH = Path("website/data/findings_index.json")
_CITATION_HINTS = ("sink_line", "context_window", "line_number", "citation")


def is_ambiguous_finding(finding: CryptographicFinding) -> bool:
    """Return True when usage or difficulty still needs investigation.

    A difficulty the scanner settled is not open to investigation, whatever its value:
    another answer from the model would not change it.
    """
    return finding.usage_category is UsageCategory.OTHER or (
        finding.migration_difficulty is MigrationDifficulty.UNKNOWN
        and settled_difficulty(finding.signer_support) is None
    )


def load_retrieval_index(index_path: str | Path | None = None) -> FindingsIndex | None:
    """Load a stored findings index for supporting retrieval.

    An omitted path uses the published website index when that file exists.
    An explicit path must exist.
    """
    from corpus.index import load_findings_index

    if index_path is None:
        if not DEFAULT_INDEX_PATH.is_file():
            return None
        return load_findings_index(DEFAULT_INDEX_PATH)
    return load_findings_index(index_path)


def _is_citation_failure(message: str) -> bool:
    lowered = message.lower()
    return any(hint in lowered for hint in _CITATION_HINTS)


def classify_sink_with_tools_and_citations(
    sink: SinkMatch,
    client: LLMCompletionClient,
    *,
    source_text: str,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_citation_attempts: int = 3,
    max_tool_calls: int = 3,
) -> CryptographicFinding:
    """Classify one sink with context tools and retry citation failures."""
    if max_citation_attempts < 1:
        raise ValueError("max_citation_attempts must be >= 1")
    if max_tool_calls < 0:
        raise ValueError("max_tool_calls must be >= 0")

    last_error = "citation validation failed"
    for _ in range(max_citation_attempts):
        try:
            finding = classify_sink_with_tools(
                sink,
                client,
                source_text=source_text,
                config=config,
                router=router,
                max_tool_calls=max_tool_calls,
            )
        except ClassificationError as exc:
            message = str(exc)
            if not _is_citation_failure(message):
                raise
            last_error = message
            continue
        check = validate_finding_against_source(finding, source_text)
        if check.is_valid:
            return finding
        last_error = "; ".join(check.errors)

    raise CitationGuardrailError(
        f"citation guardrails failed after {max_citation_attempts} attempts: {last_error}"
    )


def attach_guidance_context(
    finding: CryptographicFinding,
    index: FindingsIndex | None,
) -> CryptographicFinding:
    """Attach note ids and similar finding ids without changing citations."""
    from corpus.index import IndexedFinding
    from llm.indexed_retrieval import retrieve_similar_findings

    context = retrieve_reference_notes(finding.primitive_type, finding.usage_category)
    attached = attach_reference_notes(finding.model_dump(), context)
    updated = CryptographicFinding.model_validate(attached)
    if index is None:
        return updated

    current = IndexedFinding(
        finding_id=(
            f"live-audit:{updated.file_path}:{updated.line_number}:{updated.matched_pattern}"
        ),
        corpus_id="live-audit",
        revision="live",
        file_path=updated.file_path,
        line_number=updated.line_number,
        primitive_type=updated.primitive_type,
        matched_pattern=updated.matched_pattern,
        sink_line=updated.sink_line,
        context_window=updated.context_window,
        usage_category=updated.usage_category,
        migration_difficulty=updated.migration_difficulty,
        unclassified=False,
    )
    examples = retrieve_similar_findings(index, current)
    if not examples:
        examples = retrieve_similar_findings(
            index,
            current.model_copy(
                update={
                    "usage_category": UsageCategory.OTHER,
                    "unclassified": True,
                }
            ),
        )
    return updated.model_copy(
        update={"similar_finding_ids": [example.finding_id for example in examples]}
    )


def classify_sink_for_full_mode(
    sink: SinkMatch,
    client: LLMCompletionClient,
    *,
    source_text: str | None = None,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_citation_attempts: int = 3,
    max_tool_calls: int = 3,
    index: FindingsIndex | None = None,
) -> CryptographicFinding:
    """Run the full-mode classification path for one sink."""
    source = source_text if source_text is not None else load_source_text(str(sink["file_path"]))
    finding = classify_sink_with_tools_and_citations(
        sink,
        client,
        source_text=source,
        config=config,
        router=router,
        max_citation_attempts=max_citation_attempts,
        max_tool_calls=max_tool_calls,
    )
    if is_ambiguous_finding(finding):
        try:
            investigated = investigate_sink(
                sink,
                client,
                source_text=source,
                config=config,
                router=router,
            )
        except InvestigationError:
            investigated = finding
        else:
            check = validate_finding_against_source(investigated, source)
            if check.is_valid:
                finding = investigated
    citations = (
        finding.file_path,
        finding.line_number,
        finding.sink_line,
        finding.context_window,
        finding.matched_pattern,
    )
    enriched = attach_guidance_context(finding, index)
    assert (
        enriched.file_path,
        enriched.line_number,
        enriched.sink_line,
        enriched.context_window,
        enriched.matched_pattern,
    ) == citations
    return enriched


def classify_sinks_for_full_mode(
    sinks: list[SinkMatch],
    client: LLMCompletionClient,
    *,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_citation_attempts: int = 3,
    max_tool_calls: int = 3,
    index: FindingsIndex | None = None,
    summary: str = "",
) -> AuditReport:
    """Classify many sinks with the full-mode context path, then write guidance and a reason.

    Each is written in a call of its own and replaces what the classification call
    wrote: the guidance from the scanner's answer and the reference notes
    (``llm.guidance``), then the reason from the scanner's answer and the matched line
    (``llm.reason``).

    Raises:
        GuidanceError: No acceptable guidance came back for a finding.
        ReasonError: No acceptable reason came back for a finding.
    """
    findings: list[CryptographicFinding] = []
    for sink in sinks:
        path = Path(str(sink["file_path"]))
        source = load_source_text(str(path)) if path.is_file() else ""
        if not source:
            raise CitationGuardrailError(
                f"cannot enforce citations; source not readable: {sink['file_path']}"
            )
        finding = classify_sink_for_full_mode(
            sink,
            client,
            source_text=source,
            config=config,
            router=router,
            max_citation_attempts=max_citation_attempts,
            max_tool_calls=max_tool_calls,
            index=index,
        )
        guided = with_guidance(finding, client, router=router)
        findings.append(with_reason(guided, client, router=router))
    return AuditReport(findings=findings, summary=summary)
