"""Pin corpus entries to vendored upstream source revisions."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from pydantic import Field, ValidationError, field_validator, model_validator

from corpus.manifest import CorpusEntry, CorpusError, CorpusManifest
from schemas.audit_schema import StrictAuditModel

_COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class UpstreamPin(StrictAuditModel):
    """Recorded upstream revision for one tracked corpus entry."""

    corpus_id: str = Field(..., min_length=1)
    pinned: bool
    reason: str = Field(..., min_length=1)
    local_path: str = Field(..., min_length=1)
    upstream_path: str | None = None
    tag: str | None = None
    commit: str | None = None
    sha256: str | None = None

    @field_validator("corpus_id", "reason", "local_path")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("pin fields must be non-empty")
        return value

    @field_validator("upstream_path", "tag")
    @classmethod
    def reject_blank_optional_strings(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("pin fields must be non-empty")
        return value

    @model_validator(mode="after")
    def validate_pin_shape(self) -> UpstreamPin:
        if self.pinned:
            if not self.upstream_path or not self.tag or not self.commit or not self.sha256:
                raise ValueError("pinned entries require upstream path, tag, commit, and sha256")
            if _COMMIT_PATTERN.fullmatch(self.commit) is None:
                raise ValueError("commit must be a 40-character lowercase hex SHA")
            if _SHA256_PATTERN.fullmatch(self.sha256) is None:
                raise ValueError("sha256 must be a 64-character lowercase hex digest")
        elif self.upstream_path or self.tag or self.commit or self.sha256:
            raise ValueError("unpinned entries must omit upstream revision fields")
        return self


class UpstreamPinSet(StrictAuditModel):
    """Pinned revisions for the tracked corpus."""

    pins: list[UpstreamPin] = Field(default_factory=list)


def load_upstream_pins(path: str | Path) -> UpstreamPinSet:
    """Load and validate upstream pin metadata."""
    pin_path = Path(path)
    if not pin_path.is_file():
        raise CorpusError(f"upstream pins do not exist: {pin_path}")
    try:
        payload = json.loads(pin_path.read_text(encoding="utf-8"))
        return UpstreamPinSet.model_validate(payload)
    except (json.JSONDecodeError, ValidationError, OSError) as exc:
        raise CorpusError(f"invalid upstream pins: {exc}") from exc


def file_sha256(path: Path) -> str:
    """Return the SHA-256 digest of a source file."""
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def require_pinned_source(path: Path, *, expected_sha256: str | None = None) -> Path:
    """Return a pinned source path or raise when the file is missing or changed."""
    if not path.is_file():
        raise CorpusError(f"pinned upstream source does not exist: {path}")
    if expected_sha256 is not None and file_sha256(path) != expected_sha256:
        raise CorpusError(f"pinned upstream source hash mismatch: {path}")
    return path


def apply_upstream_pin(
    entry: CorpusEntry,
    pin: UpstreamPin,
    *,
    manifest_dir: Path,
) -> CorpusEntry:
    """Return an entry pinned to its upstream revision, or the unchanged entry."""
    if entry.corpus_id != pin.corpus_id:
        raise CorpusError(f"pin corpus_id {pin.corpus_id} does not match entry {entry.corpus_id}")
    if not pin.pinned:
        return entry
    if pin.commit is None or pin.sha256 is None:
        raise CorpusError(f"pinned entry is missing revision metadata: {pin.corpus_id}")
    require_pinned_source(
        (manifest_dir / pin.local_path).resolve(),
        expected_sha256=pin.sha256,
    )
    return entry.model_copy(update={"revision": pin.commit, "local_path": pin.local_path})


def apply_upstream_pins(
    manifest: CorpusManifest,
    pins: UpstreamPinSet,
    *,
    manifest_dir: Path,
) -> CorpusManifest:
    """Apply recorded pins to matching manifest entries."""
    by_id = {pin.corpus_id: pin for pin in pins.pins}
    updated: list[CorpusEntry] = []
    for entry in manifest.entries:
        pin = by_id.get(entry.corpus_id)
        if pin is None:
            updated.append(entry)
            continue
        updated.append(apply_upstream_pin(entry, pin, manifest_dir=manifest_dir))
    return manifest.model_copy(update={"entries": updated})


def verify_tracked_pins(
    manifest: CorpusManifest,
    pins: UpstreamPinSet,
    *,
    manifest_dir: Path,
) -> None:
    """Confirm tracked entries match recorded pins and vendored sources exist."""
    by_id = {pin.corpus_id: pin for pin in pins.pins}
    missing = [entry.corpus_id for entry in manifest.entries if entry.corpus_id not in by_id]
    if missing:
        raise CorpusError(f"tracked entries missing pin records: {', '.join(missing)}")
    for entry in manifest.entries:
        pin = by_id[entry.corpus_id]
        if pin.pinned:
            if entry.revision != pin.commit:
                raise CorpusError(
                    f"{entry.corpus_id} revision {entry.revision} does not match pin {pin.commit}"
                )
            if entry.local_path != pin.local_path:
                raise CorpusError(f"{entry.corpus_id} local_path does not match pin record")
            require_pinned_source(
                (manifest_dir / entry.local_path).resolve(),
                expected_sha256=pin.sha256,
            )
        else:
            if entry.local_path != pin.local_path:
                raise CorpusError(f"{entry.corpus_id} local_path does not match pin record")
            source = (manifest_dir / entry.local_path).resolve()
            if not source.is_file():
                raise CorpusError(f"corpus path does not exist: {source}")
