"""Classify sinks then enforce deterministic citation guardrails with retries."""

from __future__ import annotations

from pathlib import Path

from llm.classifier import (
    ClassifierConfig,
    LLMCompletionClient,
    ModelRouterConfig,
    SinkMatch,
    classify_sink,
    load_router_config_from_env,
)
from scanner.citation_guardrails import (
    CitationGuardrailError,
    load_source_text,
    retry_until_citations_valid,
)
from schemas.audit_schema import AuditReport, CryptographicFinding


def classify_sink_with_guardrails(
    sink: SinkMatch,
    client: LLMCompletionClient,
    *,
    source_text: str | None = None,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_citation_attempts: int = 3,
) -> CryptographicFinding:
    """Classify one sink, validating citations against source and retrying on mismatch."""
    cfg = config or ClassifierConfig()
    resolved_router = router or load_router_config_from_env(cfg)
    source = source_text if source_text is not None else load_source_text(str(sink["file_path"]))

    def _produce(attempt: int, previous_error: str | None) -> CryptographicFinding:
        # previous_error is citation-focused; schema retries remain inside classify_sink.
        _ = attempt, previous_error
        return classify_sink(sink, client, config=cfg, router=resolved_router)

    return retry_until_citations_valid(
        _produce,
        source,
        max_attempts=max_citation_attempts,
    )


def classify_sinks_with_guardrails(
    sinks: list[SinkMatch],
    client: LLMCompletionClient,
    *,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_citation_attempts: int = 3,
    summary: str = "",
) -> AuditReport:
    """Classify many sinks with per-finding citation enforcement."""
    findings: list[CryptographicFinding] = []
    for sink in sinks:
        path = Path(str(sink["file_path"]))
        source = load_source_text(str(path)) if path.is_file() else ""
        if not source:
            raise CitationGuardrailError(
                f"cannot enforce citations; source not readable: {sink['file_path']}"
            )
        findings.append(
            classify_sink_with_guardrails(
                sink,
                client,
                source_text=source,
                config=config,
                router=router,
                max_citation_attempts=max_citation_attempts,
            )
        )
    return AuditReport(findings=findings, summary=summary)
