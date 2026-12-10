"""Corpus manifest models and loading."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import Field, ValidationError, field_validator

from schemas.audit_schema import StrictAuditModel


class CorpusError(Exception):
    """Raised when a corpus manifest or scan input is invalid."""


class CorpusEntry(StrictAuditModel):
    """One pinned public source in the tracked corpus."""

    corpus_id: str = Field(..., min_length=1)
    source_identity: str = Field(..., min_length=1)
    public_location: str = Field(..., min_length=1)
    revision: str = Field(..., min_length=1)
    usage_signal: str = Field(..., min_length=1)
    local_path: str = Field(..., min_length=1)
    usage_value: int | None = Field(default=None, ge=0)
    usage_source: str | None = None

    @field_validator(
        "corpus_id", "source_identity", "public_location", "revision", "usage_signal", "local_path"
    )
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("corpus fields must be non-empty")
        return value


class CorpusManifest(StrictAuditModel):
    """Pinned set of corpus entries to scan."""

    entries: list[CorpusEntry] = Field(default_factory=list)
    usage_threshold: int | None = Field(default=None, ge=0)
    usage_signal: str | None = None


def load_corpus_manifest(path: str | Path) -> CorpusManifest:
    """Load and validate a corpus manifest JSON file."""
    manifest_path = Path(path)
    if not manifest_path.is_file():
        raise CorpusError(f"corpus manifest does not exist: {manifest_path}")
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        return CorpusManifest.model_validate(payload)
    except (json.JSONDecodeError, ValidationError, OSError) as exc:
        raise CorpusError(f"invalid corpus manifest: {exc}") from exc


def resolve_entry_path(entry: CorpusEntry, *, manifest_dir: Path) -> Path:
    """Resolve an entry path relative to the manifest directory when needed."""
    candidate = Path(entry.local_path)
    if candidate.is_absolute():
        return candidate
    return (manifest_dir / candidate).resolve()
