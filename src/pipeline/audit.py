"""Reusable audit orchestrator for CLI and future HTTP API surfaces.

Wires deterministic scanning to optional guarded LLM classification and always
returns a validated ``AuditReport``. This module may import scanner, schemas,
and llm; scanner/schemas remain LLM-free.
"""

from __future__ import annotations

import unicodedata
from enum import StrEnum
from pathlib import Path
from tempfile import TemporaryDirectory

from llm.classifier import (
    LLMCompletionClient,
    OpenAICompatibleClient,
    map_matched_pattern_to_primitive,
)
from llm.full_classifier import classify_sinks_for_full_mode, load_retrieval_index
from scanner.limits import (
    MAX_FILE_NAME_CHARS,
    MAX_SOURCE_CHARS,
    MAX_UNTRUSTED_CONTEXT_CHARS,
    MAX_UNTRUSTED_FINDINGS,
    MAX_WINDOW_SIZE,
    ScanLimitError,
)
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    UsageCategory,
    signer_fields,
)


class AuditMode(StrEnum):
    """How far the pipeline should run for a single Solidity file."""

    SCAN_ONLY = "scan-only"
    FULL = "full"


class PipelineError(Exception):
    """Raised when audit inputs or configuration are invalid."""


def _require_solidity_file(file_path: Path) -> Path:
    """Validate that ``file_path`` exists and looks like a Solidity source."""
    if not file_path.exists():
        raise PipelineError(f"path does not exist: {file_path}")
    if not file_path.is_file():
        raise PipelineError(f"path is not a file: {file_path}")
    if file_path.suffix.lower() != ".sol":
        raise PipelineError(f"expected a .sol file, got: {file_path}")
    return file_path


def sink_to_scan_only_finding(sink: dict[str, str | int]) -> CryptographicFinding:
    """Map a scanner sink to a report finding with unset semantic fields.

    ``usage_category`` / ``migration_difficulty`` are placeholders so callers
    still receive a single ``AuditReport`` shape without invoking the LLM.
    """
    matched_pattern = str(sink["matched_pattern"])
    return CryptographicFinding(
        file_path=str(sink["file_path"]),
        line_number=int(sink["line_number"]),
        primitive_type=map_matched_pattern_to_primitive(matched_pattern),
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern=matched_pattern,
        sink_line=str(sink["sink_line"]),
        context_window=str(sink["context_window"]),
        rationale="",
        migration_guidance="",
        **signer_fields(sink),
    )


def build_scan_only_report(
    sinks: list[dict[str, str | int]],
    *,
    summary: str = "",
) -> AuditReport:
    """Convert scanner sinks into an ``AuditReport`` without LLM classification."""
    findings = [sink_to_scan_only_finding(sink) for sink in sinks]
    default_summary = (
        f"scan-only: {len(findings)} cryptographic sink(s); semantic fields unset (OTHER / UNKNOWN)"
    )
    return AuditReport(findings=findings, summary=summary or default_summary)


def resolve_llm_client(
    client: LLMCompletionClient | None = None,
) -> LLMCompletionClient:
    """Return the provided client or construct one from environment variables."""
    if client is not None:
        return client
    return OpenAICompatibleClient.from_env()


def run_audit(
    file_path: str | Path,
    *,
    mode: AuditMode | str = AuditMode.SCAN_ONLY,
    client: LLMCompletionClient | None = None,
    window_size: int = 15,
    summary: str = "",
    max_citation_attempts: int = 3,
    index_path: str | Path | None = None,
    max_tool_calls: int = 3,
    follow_imports: bool = True,
    max_findings: int | None = None,
    max_context_chars: int | None = None,
) -> AuditReport:
    """Run the audit pipeline for one Solidity file.

    Args:
        file_path: Path to a ``.sol`` source file.
        mode: ``scan-only`` skips the LLM; ``full`` classifies with guardrails.
        client: Optional LLM client. Required for ``full`` unless env is set.
        window_size: Scanner context window radius (lines before/after sink).
        summary: Optional report summary override.
        max_citation_attempts: Guardrail retries per sink in ``full`` mode.
        index_path: Optional stored findings index used as supporting context.
        max_tool_calls: Maximum read-only context tool calls per sink.
        follow_imports: Let the scanner read files that the source imports with
            a relative path, to resolve constants they declare.
        max_findings: Most findings the file may have, or ``None`` for no limit.
        max_context_chars: Most characters of source the findings may quote in
            total, or ``None`` for no limit.

    Returns:
        A validated ``AuditReport``.

    Raises:
        PipelineError: The input is not a Solidity file, or it is past
            ``max_findings`` or ``max_context_chars``.
    """
    path = _require_solidity_file(Path(file_path))
    resolved_mode = AuditMode(mode)
    try:
        sinks = scan_solidity_file(
            str(path),
            window_size=window_size,
            follow_imports=follow_imports,
            max_findings=max_findings,
            max_context_chars=max_context_chars,
        )
    except ScanLimitError as exc:
        raise PipelineError(f"source is too large to report: {exc}") from exc

    if resolved_mode is AuditMode.SCAN_ONLY:
        return build_scan_only_report(sinks, summary=summary)

    llm_client = resolve_llm_client(client)
    from corpus.manifest import CorpusError

    try:
        index = load_retrieval_index(index_path)
    except CorpusError as exc:
        raise PipelineError(str(exc)) from exc
    return classify_sinks_for_full_mode(
        sinks,
        llm_client,
        max_citation_attempts=max_citation_attempts,
        max_tool_calls=max_tool_calls,
        index=index,
        summary=summary,
    )


def run_path_audit(
    path: str | Path,
    *,
    mode: AuditMode | str = AuditMode.SCAN_ONLY,
    client: LLMCompletionClient | None = None,
    window_size: int = 15,
    summary: str = "",
    max_citation_attempts: int = 3,
    ignore_dir_names: frozenset[str] | None = None,
    index_path: str | Path | None = None,
    max_tool_calls: int = 3,
) -> AuditReport:
    """Audit a single ``.sol`` file or all discoverable files under a directory.

    Reuses ``run_audit`` per file and merges findings into one ``AuditReport``.
    """
    # Local import keeps the single-file orchestrator free of discovery coupling
    # for callers that only ever pass one contract path.
    from pipeline.discovery import DEFAULT_IGNORE_DIR_NAMES, discover_solidity_files

    resolved_ignores = DEFAULT_IGNORE_DIR_NAMES if ignore_dir_names is None else ignore_dir_names
    files = discover_solidity_files(path, ignore_dir_names=resolved_ignores)
    if not files:
        return AuditReport(
            findings=[],
            summary=summary or f"no Solidity files discovered under {path}",
        )

    # Resolve LLM client once for full mode so env validation happens up front.
    resolved_mode = AuditMode(mode)
    shared_client: LLMCompletionClient | None = None
    if resolved_mode is AuditMode.FULL:
        shared_client = resolve_llm_client(client)

    findings: list[CryptographicFinding] = []
    for file_path in files:
        partial = run_audit(
            file_path,
            mode=resolved_mode,
            client=shared_client,
            window_size=window_size,
            max_citation_attempts=max_citation_attempts,
            index_path=index_path,
            max_tool_calls=max_tool_calls,
        )
        findings.extend(partial.findings)

    default_summary = (
        f"audited {len(files)} file(s); {len(findings)} finding(s); mode={resolved_mode.value}"
    )
    return AuditReport(findings=findings, summary=summary or default_summary)


# Pasted source is written under this name, whatever the caller calls it.
_TEMPORARY_FILE_NAME = "source.sol"


def _safe_sol_file_name(file_name: str) -> str:
    """Return a basename that always ends with ``.sol`` (no directory components).

    Raises:
        PipelineError: The name holds a control, formatting or unpaired surrogate
            character. Such a name could rewrite a terminal line or hide its
            real extension where the report is shown.
    """
    if any(unicodedata.category(character).startswith("C") for character in file_name):
        raise PipelineError("file_name has characters that are not allowed in a file name")
    raw = Path(file_name).name.strip() or "uploaded.sol"
    if not raw.lower().endswith(".sol"):
        raw = f"{raw}.sol"
    return raw


def run_source_audit(
    source: str,
    *,
    file_name: str = "uploaded.sol",
    mode: AuditMode | str = AuditMode.SCAN_ONLY,
    client: LLMCompletionClient | None = None,
    window_size: int = 15,
    summary: str = "",
    max_citation_attempts: int = 3,
    index_path: str | Path | None = None,
    max_tool_calls: int = 3,
) -> AuditReport:
    """Audit Solidity source text by writing a temporary ``.sol`` file.

    Intended for HTTP/API upload flows. Reuses ``run_audit`` so citation
    guardrails still validate against on-disk contents for the request lifetime.
    The temporary file has a fixed name. ``file_name`` is only how the report
    names the source: each finding's ``file_path`` is its base name, ending in
    ``.sol``, and never a path on this machine.

    Imports are not followed. The text arrives without its project, so a relative
    import would name a file next to the temporary file, not the one the author
    meant, and the result must not depend on what else is on this machine.

    The text is not trusted. It is refused when it is longer than
    ``MAX_SOURCE_CHARS``, when ``file_name`` or ``window_size`` is past its limit,
    and when the report would hold more than ``MAX_UNTRUSTED_FINDINGS`` findings
    or quote more than ``MAX_UNTRUSTED_CONTEXT_CHARS`` characters.
    """
    if not source.strip():
        raise PipelineError("source is empty")
    if len(source) > MAX_SOURCE_CHARS:
        raise PipelineError(f"source is longer than {MAX_SOURCE_CHARS} characters")
    if len(file_name) > MAX_FILE_NAME_CHARS:
        raise PipelineError(f"file_name is longer than {MAX_FILE_NAME_CHARS} characters")
    if not 0 <= window_size <= MAX_WINDOW_SIZE:
        raise PipelineError(f"window_size must be between 0 and {MAX_WINDOW_SIZE}")
    try:
        encoded = source.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PipelineError("source is not valid Unicode text") from exc

    display_name = _safe_sol_file_name(file_name)
    with TemporaryDirectory(prefix="pqc-audit-") as tmp_dir:
        path = Path(tmp_dir) / _TEMPORARY_FILE_NAME
        path.write_bytes(encoded)
        report = run_audit(
            path,
            mode=mode,
            client=client,
            window_size=window_size,
            summary=summary,
            max_citation_attempts=max_citation_attempts,
            index_path=index_path,
            max_tool_calls=max_tool_calls,
            follow_imports=False,
            max_findings=MAX_UNTRUSTED_FINDINGS,
            max_context_chars=MAX_UNTRUSTED_CONTEXT_CHARS,
        )
    findings = [
        finding.model_copy(update={"file_path": display_name}) for finding in report.findings
    ]
    return report.model_copy(update={"findings": findings})
