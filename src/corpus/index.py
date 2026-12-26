"""Scan a pinned corpus and store line-accurate findings."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError, field_validator, model_validator

from corpus.manifest import (
    CorpusEntry,
    CorpusError,
    CorpusManifest,
    load_corpus_manifest,
    resolve_entry_path,
)
from corpus.upstream import PackageSummary, UpstreamSource, split_upstream_line_url
from llm.classifier import map_matched_pattern_to_primitive
from pipeline.discovery import discover_solidity_files
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import (
    MAX_KEY_CHECK_CALL_CHARS,
    MAX_KEY_CHECK_NOTE_CHARS,
    ExpectedSigner,
    MigrationDifficulty,
    PrimitiveType,
    SignatureForm,
    StrictAuditModel,
    UsageCategory,
    signer_fields,
)

__all__ = ["CorpusError"]


class IndexedFinding(StrictAuditModel):
    """One stored corpus finding with a stable identity and citation."""

    finding_id: str = Field(..., min_length=1)
    corpus_id: str = Field(..., min_length=1)
    revision: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    line_number: int = Field(..., ge=1)
    primitive_type: PrimitiveType
    matched_pattern: str = Field(..., min_length=1)
    sink_line: str = Field(..., min_length=1)
    context_window: str = Field(..., min_length=1)
    usage_category: UsageCategory = UsageCategory.OTHER
    migration_difficulty: MigrationDifficulty = MigrationDifficulty.UNKNOWN
    unclassified: bool = True
    upstream_url: str | None = None
    expected_signer: ExpectedSigner = ExpectedSigner.NOT_READ
    signature_form: SignatureForm = SignatureForm.NOT_READ
    key_check_note: str = Field(default="", max_length=MAX_KEY_CHECK_NOTE_CHARS)
    key_check_call: str = Field(default="", max_length=MAX_KEY_CHECK_CALL_CHARS)

    @field_validator("upstream_url")
    @classmethod
    def _upstream_url_is_a_line_address(cls, value: str | None) -> str | None:
        if value is not None:
            split_upstream_line_url(value)
        return value


class CorpusEntryResult(StrictAuditModel):
    """Stored scan outcome for one corpus entry.

    ``upstream`` is set for a source copied from a public file. Its findings then each
    carry the address of their own line in that file, and no other address.
    """

    corpus_id: str = Field(..., min_length=1)
    source_identity: str = Field(..., min_length=1)
    revision: str = Field(..., min_length=1)
    status: Literal["ok", "failed"]
    findings: list[IndexedFinding] = Field(default_factory=list)
    error: str = ""
    file_count: int = Field(default=0, ge=0)
    scanned_revision: str = ""
    upstream: UpstreamSource | None = None

    @model_validator(mode="after")
    def _finding_addresses_match_the_upstream_file(self) -> CorpusEntryResult:
        for finding in self.findings:
            expected = (
                None if self.upstream is None else self.upstream.line_url(finding.line_number)
            )
            if finding.upstream_url != expected:
                raise ValueError(
                    f"finding {finding.finding_id} does not link to its line in the upstream file"
                )
        return self


class IndexSummary(StrictAuditModel):
    """Published counts derived from stored corpus results."""

    tracked_repositories: int = Field(default=0, ge=0)
    successful_scans: int = Field(default=0, ge=0)
    failed_scans: int = Field(default=0, ge=0)
    repositories_without_named_sinks: int = Field(default=0, ge=0)
    finding_count: int = Field(default=0, ge=0)
    percent_without_named_sinks: float | None = None


class FindingsIndex(StrictAuditModel):
    """Stored findings for a corpus scan.

    ``packages`` is the per-package summary of the same entries. It is absent from an
    index that was written without one.
    """

    entries: list[CorpusEntryResult] = Field(default_factory=list)
    summary: IndexSummary = Field(default_factory=IndexSummary)
    packages: PackageSummary | None = None

    @model_validator(mode="after")
    def _packages_count_the_entries(self) -> FindingsIndex:
        if self.packages is None:
            return self
        if self.packages.source_count != len(self.entries):
            raise ValueError("packages must count every entry once")
        if self.packages.finding_count != sum(len(entry.findings) for entry in self.entries):
            raise ValueError("packages must count every finding once")
        return self


def stable_finding_id(
    *,
    corpus_id: str,
    revision: str,
    file_path: str,
    line_number: int,
    matched_pattern: str,
) -> str:
    """Return a deterministic finding identity."""
    return f"{corpus_id}:{revision}:{file_path}:{line_number}:{matched_pattern}"


def _stable_file_path(file_path: Path, root: Path) -> str:
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.name


def _scan_entry(entry: CorpusEntry, *, manifest_dir: Path, window_size: int) -> CorpusEntryResult:
    target = resolve_entry_path(entry, manifest_dir=manifest_dir)
    if not target.exists():
        raise CorpusError(f"corpus path does not exist: {target}")

    files = discover_solidity_files(target)
    root = target if target.is_dir() else target.parent
    findings: list[IndexedFinding] = []
    for file_path in files:
        stable_path = _stable_file_path(file_path, root)
        for sink in scan_solidity_file(str(file_path), window_size=window_size):
            matched_pattern = str(sink["matched_pattern"])
            line_number = int(sink["line_number"])
            key_check = signer_fields(sink)
            findings.append(
                IndexedFinding(
                    finding_id=stable_finding_id(
                        corpus_id=entry.corpus_id,
                        revision=entry.revision,
                        file_path=stable_path,
                        line_number=line_number,
                        matched_pattern=matched_pattern,
                    ),
                    corpus_id=entry.corpus_id,
                    revision=entry.revision,
                    file_path=stable_path,
                    line_number=line_number,
                    primitive_type=map_matched_pattern_to_primitive(matched_pattern),
                    matched_pattern=matched_pattern,
                    sink_line=str(sink["sink_line"]),
                    context_window=str(sink["context_window"]),
                    usage_category=UsageCategory.OTHER,
                    migration_difficulty=MigrationDifficulty.UNKNOWN,
                    unclassified=True,
                    expected_signer=key_check["expected_signer"],
                    signature_form=key_check["signature_form"],
                    key_check_note=key_check["key_check_note"],
                    key_check_call=key_check["key_check_call"],
                )
            )
    return CorpusEntryResult(
        corpus_id=entry.corpus_id,
        source_identity=entry.source_identity,
        revision=entry.revision,
        status="ok",
        findings=findings,
        error="",
        file_count=len(files),
        scanned_revision=entry.revision,
    )


def proportion_without_named_sinks(index: FindingsIndex) -> IndexSummary:
    """Compute the share of successfully scanned repositories with no named sinks."""
    successful = [entry for entry in index.entries if entry.status == "ok"]
    failed = [entry for entry in index.entries if entry.status != "ok"]
    without_sinks = [entry for entry in successful if len(entry.findings) == 0]
    finding_count = sum(len(entry.findings) for entry in index.entries)
    denominator = len(successful)
    percentage: float | None
    if denominator == 0:
        percentage = None
    else:
        percentage = (len(without_sinks) / denominator) * 100
    return IndexSummary(
        tracked_repositories=len(index.entries),
        successful_scans=denominator,
        failed_scans=len(failed),
        repositories_without_named_sinks=len(without_sinks),
        finding_count=finding_count,
        percent_without_named_sinks=percentage,
    )


def _with_summary(entries: list[CorpusEntryResult]) -> FindingsIndex:
    index = FindingsIndex(entries=entries)
    return FindingsIndex(entries=entries, summary=proportion_without_named_sinks(index))


def scan_corpus(
    manifest: CorpusManifest | str | Path,
    *,
    manifest_dir: Path | None = None,
    window_size: int = 15,
    fail_missing: bool = True,
) -> FindingsIndex:
    """Scan every corpus entry in scan-only mode and return a stored index."""
    if isinstance(manifest, CorpusManifest):
        loaded = manifest
        base_dir = manifest_dir or Path.cwd()
    else:
        manifest_path = Path(manifest)
        loaded = load_corpus_manifest(manifest_path)
        base_dir = manifest_dir or manifest_path.parent

    results: list[CorpusEntryResult] = []
    for entry in loaded.entries:
        try:
            results.append(_scan_entry(entry, manifest_dir=base_dir, window_size=window_size))
        except (CorpusError, OSError, ValueError) as exc:
            if fail_missing:
                raise CorpusError(str(exc)) from exc
            results.append(
                CorpusEntryResult(
                    corpus_id=entry.corpus_id,
                    source_identity=entry.source_identity,
                    revision=entry.revision,
                    status="failed",
                    findings=[],
                    error=str(exc),
                    file_count=0,
                    scanned_revision="",
                )
            )
    return _with_summary(results)


def write_findings_index(index: FindingsIndex, path: str | Path) -> None:
    """Write a findings index as JSON."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(index.model_dump_json(indent=2) + "\n", encoding="utf-8")


def load_findings_index(path: str | Path) -> FindingsIndex:
    """Load a stored findings index."""
    target = Path(path)
    if not target.is_file():
        raise CorpusError(f"findings index does not exist: {target}")
    try:
        return FindingsIndex.model_validate_json(target.read_text(encoding="utf-8"))
    except (ValidationError, OSError) as exc:
        raise CorpusError(f"invalid findings index: {exc}") from exc


def refresh_corpus_index(
    manifest: CorpusManifest | str | Path,
    previous: FindingsIndex | None,
    *,
    manifest_dir: Path | None = None,
    window_size: int = 15,
) -> FindingsIndex:
    """Rescan entries whose revision changed and keep unchanged successful results."""
    if isinstance(manifest, CorpusManifest):
        loaded = manifest
        base_dir = manifest_dir or Path.cwd()
    else:
        manifest_path = Path(manifest)
        loaded = load_corpus_manifest(manifest_path)
        base_dir = manifest_dir or manifest_path.parent

    previous_by_id = {entry.corpus_id: entry for entry in previous.entries} if previous else {}
    results: list[CorpusEntryResult] = []
    for entry in loaded.entries:
        prior = previous_by_id.get(entry.corpus_id)
        if prior is not None and prior.status == "ok" and prior.scanned_revision == entry.revision:
            results.append(prior)
            continue
        try:
            results.append(_scan_entry(entry, manifest_dir=base_dir, window_size=window_size))
        except (CorpusError, OSError, ValueError) as exc:
            if prior is not None and prior.findings:
                results.append(
                    prior.model_copy(
                        update={
                            "status": "failed",
                            "error": str(exc),
                            "revision": prior.revision,
                        }
                    )
                )
            else:
                results.append(
                    CorpusEntryResult(
                        corpus_id=entry.corpus_id,
                        source_identity=entry.source_identity,
                        revision=entry.revision,
                        status="failed",
                        findings=[],
                        error=str(exc),
                        file_count=0,
                        scanned_revision="",
                    )
                )
    return _with_summary(results)


def search_findings(
    index: FindingsIndex,
    *,
    corpus_id: str | None = None,
    primitive: str | None = None,
    file_path: str | None = None,
) -> list[IndexedFinding]:
    """Return stored findings matching optional filters."""
    matches: list[IndexedFinding] = []
    for entry in index.entries:
        if corpus_id is not None and entry.corpus_id != corpus_id:
            continue
        for finding in entry.findings:
            if primitive is not None and finding.primitive_type.value != primitive:
                continue
            if file_path is not None and finding.file_path != file_path:
                continue
            matches.append(finding)
    return matches


def get_finding(index: FindingsIndex, finding_id: str) -> IndexedFinding:
    """Return one stored finding by stable id."""
    if not finding_id.strip():
        raise CorpusError("finding_id must be non-empty")
    for entry in index.entries:
        for finding in entry.findings:
            if finding.finding_id == finding_id:
                return finding
    raise CorpusError(f"unknown finding id: {finding_id}")
