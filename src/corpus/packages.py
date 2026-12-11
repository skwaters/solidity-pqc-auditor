"""Attach upstream locations to a scanned index and count its findings by package.

Both steps are pure: they read a scanned index, the manifest and the pin records, and
return a new index. Nothing is fetched and no model call is made.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePosixPath

from pydantic import ValidationError

from corpus.index import CorpusEntryResult, FindingsIndex, IndexedFinding
from corpus.manifest import CorpusError, CorpusManifest
from corpus.pin import UpstreamPin, UpstreamPinSet
from corpus.upstream import (
    LOCAL_PACKAGE,
    KindTotal,
    PackageRow,
    PackageSummary,
    UpstreamSource,
    repository_package,
)
from pipeline.sink_catalog import build_sink_catalog
from schemas.audit_schema import PrimitiveType


def kind_titles() -> dict[PrimitiveType, str]:
    """Return the title of every sink kind, in the catalogue's display order."""
    catalog = build_sink_catalog()
    return {entry.kind: entry.title for group in catalog.groups for entry in group.kinds}


def upstream_source(repository: str, pin: UpstreamPin) -> UpstreamSource | None:
    """Return the upstream file a pin records, or ``None`` for an unpinned entry.

    Raises:
        CorpusError: The repository, path, tag or commit is not in the accepted form.
    """
    if not pin.pinned:
        return None
    try:
        return UpstreamSource.model_validate(
            {
                "repository": repository,
                "path": pin.upstream_path,
                "tag": pin.tag,
                "commit": pin.commit,
            }
        )
    except ValidationError as exc:
        raise CorpusError(f"{pin.corpus_id} has no usable upstream location: {exc}") from exc


def _with_upstream(
    result: CorpusEntryResult, upstream: UpstreamSource | None, pin: UpstreamPin
) -> CorpusEntryResult:
    if upstream is None:
        return result
    if result.revision != upstream.commit:
        raise CorpusError(f"{result.corpus_id} was scanned at a revision other than its pin")
    vendored_name = PurePosixPath(pin.local_path).name
    findings: list[IndexedFinding] = []
    for finding in result.findings:
        if finding.file_path != vendored_name:
            raise CorpusError(
                f"{finding.finding_id} is not in the pinned file {vendored_name}, "
                "so its upstream line is unknown"
            )
        findings.append(
            IndexedFinding.model_validate(
                {**finding.model_dump(), "upstream_url": upstream.line_url(finding.line_number)}
            )
        )
    return CorpusEntryResult.model_validate(
        {**result.model_dump(), "findings": findings, "upstream": upstream}
    )


def attach_upstream(
    index: FindingsIndex, manifest: CorpusManifest, pins: UpstreamPinSet
) -> FindingsIndex:
    """Return the index with each pinned entry linked to its upstream file.

    Raises:
        CorpusError: An entry has no manifest entry or pin record, an upstream location
            is not in the accepted form, or a finding is not in the pinned file.
    """
    repositories = {entry.corpus_id: entry.public_location for entry in manifest.entries}
    pins_by_id = {pin.corpus_id: pin for pin in pins.pins}
    entries: list[CorpusEntryResult] = []
    for result in index.entries:
        pin = pins_by_id.get(result.corpus_id)
        repository = repositories.get(result.corpus_id)
        if pin is None or repository is None:
            raise CorpusError(f"{result.corpus_id} has no manifest entry or pin record")
        entries.append(_with_upstream(result, upstream_source(repository, pin), pin))
    return FindingsIndex(entries=entries, summary=index.summary, packages=index.packages)


def _row(repository: str | None, package: str, entries: Sequence[CorpusEntryResult]) -> PackageRow:
    counts: dict[PrimitiveType, int] = {}
    for kind in kind_titles():
        found = sum(
            1 for entry in entries for finding in entry.findings if finding.primitive_type == kind
        )
        if found:
            counts[kind] = found
    return PackageRow(
        package=package,
        repository=repository,
        source_count=len(entries),
        sources_without_named_sinks=sum(
            1 for entry in entries if entry.status == "ok" and not entry.findings
        ),
        finding_count=sum(len(entry.findings) for entry in entries),
        findings_by_kind=counts,
    )


def summarise_packages(entries: Sequence[CorpusEntryResult]) -> PackageSummary:
    """Count stored findings by package and by sink kind.

    Entries are grouped by the repository of their upstream file. Entries with no
    upstream file share one row, which is listed last. The other rows are in order of
    findings, most first, then by name. Kinds are in the catalogue's display order,
    and only the kinds that were found are listed.
    """
    grouped: dict[str | None, list[CorpusEntryResult]] = {}
    for entry in entries:
        repository = None if entry.upstream is None else entry.upstream.repository
        grouped.setdefault(repository, []).append(entry)
    rows = [
        _row(
            repository,
            LOCAL_PACKAGE if repository is None else repository_package(repository),
            members,
        )
        for repository, members in grouped.items()
    ]
    rows.sort(key=lambda row: (row.repository is None, -row.finding_count, row.package.casefold()))
    kinds = [
        KindTotal(kind=kind, title=title, finding_count=total)
        for kind, title in kind_titles().items()
        if (total := sum(row.findings_by_kind.get(kind, 0) for row in rows))
    ]
    return PackageSummary(kinds=kinds, packages=rows)


def with_packages(index: FindingsIndex) -> FindingsIndex:
    """Return the index with its per-package summary filled in."""
    return FindingsIndex(
        entries=index.entries, summary=index.summary, packages=summarise_packages(index.entries)
    )
