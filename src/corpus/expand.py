"""Admit corpus candidates that meet a published minimum usage threshold."""

from __future__ import annotations

from pydantic import Field, ValidationError

from corpus.manifest import CorpusEntry, CorpusManifest
from schemas.audit_schema import StrictAuditModel


class CorpusExpansionError(Exception):
    """Raised when a candidate cannot be evaluated."""


class CorpusCandidate(StrictAuditModel):
    """A public source proposed for corpus admission."""

    corpus_id: str = Field(..., min_length=1)
    source_identity: str = Field(..., min_length=1)
    public_location: str = Field(..., min_length=1)
    revision: str = Field(..., min_length=1)
    usage_signal: str = Field(..., min_length=1)
    local_path: str = Field(..., min_length=1)
    usage_value: int | None = Field(default=None, ge=0)
    usage_source: str | None = None


class AdmissionDecision(StrictAuditModel):
    """Outcome of evaluating one candidate against the usage rule."""

    corpus_id: str
    admitted: bool
    reason: str


def admit_corpus_candidates(
    manifest: CorpusManifest,
    candidates: list[CorpusCandidate],
    *,
    threshold: int,
    usage_signal: str,
) -> tuple[CorpusManifest, list[AdmissionDecision]]:
    """Admit candidates at or above ``threshold`` and reject the rest."""
    if threshold < 0:
        raise CorpusExpansionError("threshold must be >= 0")
    if not usage_signal.strip():
        raise CorpusExpansionError("usage_signal must be non-empty")

    existing = {(entry.source_identity, entry.revision) for entry in manifest.entries}
    admitted_entries = list(manifest.entries)
    decisions: list[AdmissionDecision] = []

    for candidate in candidates:
        identity = (candidate.source_identity, candidate.revision)
        if identity in existing:
            decisions.append(
                AdmissionDecision(
                    corpus_id=candidate.corpus_id,
                    admitted=False,
                    reason="duplicate source identity and revision",
                )
            )
            continue
        if candidate.usage_value is None or not (candidate.usage_source or "").strip():
            decisions.append(
                AdmissionDecision(
                    corpus_id=candidate.corpus_id,
                    admitted=False,
                    reason="missing usage measurement",
                )
            )
            continue
        if candidate.usage_value < threshold:
            decisions.append(
                AdmissionDecision(
                    corpus_id=candidate.corpus_id,
                    admitted=False,
                    reason="below usage threshold",
                )
            )
            continue
        try:
            entry = CorpusEntry(
                corpus_id=candidate.corpus_id,
                source_identity=candidate.source_identity,
                public_location=candidate.public_location,
                revision=candidate.revision,
                usage_signal=candidate.usage_signal or usage_signal,
                local_path=candidate.local_path,
                usage_value=candidate.usage_value,
                usage_source=candidate.usage_source,
            )
        except ValidationError as exc:
            raise CorpusExpansionError(str(exc)) from exc
        admitted_entries.append(entry)
        existing.add(identity)
        decisions.append(
            AdmissionDecision(
                corpus_id=candidate.corpus_id,
                admitted=True,
                reason="meets usage threshold",
            )
        )

    updated = CorpusManifest(
        entries=admitted_entries,
        usage_threshold=threshold,
        usage_signal=usage_signal,
    )
    return updated, decisions
