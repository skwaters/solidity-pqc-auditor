"""Held-out benchmark: per-sink recall and precision on sources the rules were not written for.

The golden dataset scores each fixture as a whole. This module scores individual
sinks: a scanner finding counts only when its line and kind match a hand-made label.
Everything here is deterministic; there are no network or LLM calls.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import Field, ValidationError, field_validator, model_validator

from llm.classifier import map_matched_pattern_to_primitive
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import PrimitiveType, StrictAuditModel

DEFAULT_DATASET = Path(__file__).resolve().parent / "heldout_dataset"
DEFAULT_MANIFEST = DEFAULT_DATASET / "manifest.json"

README_BLOCK_START = "<!-- heldout-benchmark:start -->"
README_BLOCK_END = "<!-- heldout-benchmark:end -->"

# Labelled kinds the scanner has no primitive type for yet. Labels of these kinds
# count as false negatives until the scanner can report them.
UNSCANNED_KINDS: frozenset[str] = frozenset({"ERC1271", "ERC2612_PERMIT"})
LABEL_KINDS: frozenset[str] = frozenset(member.value for member in PrimitiveType) | UNSCANNED_KINDS

_COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

SinkKey = tuple[int, str]
"""A sink identity inside one file: (1-based line number, kind)."""


class HeldoutError(Exception):
    """Raised when the held-out manifest, a pinned source, or a label is invalid."""


class SourceRole(StrEnum):
    """Why a source is in the benchmark."""

    LIBRARY = "library"
    CONSUMER = "consumer"
    CONTROL = "control"


class LabelledSink(StrictAuditModel):
    """One hand-labelled sink: a line, its kind, and text that must be on that line."""

    line: int = Field(..., ge=1)
    kind: str
    text: str = Field(..., min_length=1)

    @field_validator("kind")
    @classmethod
    def validate_kind(cls, value: str) -> str:
        if value not in LABEL_KINDS:
            raise ValueError(f"unknown sink kind: {value!r}")
        return value

    @field_validator("text")
    @classmethod
    def reject_blank_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("label text must be non-empty")
        return value

    @property
    def key(self) -> SinkKey:
        return (self.line, self.kind)


class HeldoutSource(StrictAuditModel):
    """One vendored upstream file with its pin and its labelled sinks."""

    source_id: str = Field(..., min_length=1)
    repository: str = Field(..., min_length=1)
    ref: str = Field(..., min_length=1)
    commit: str
    upstream_path: str = Field(..., min_length=1)
    local_path: str = Field(..., min_length=1)
    license: str = Field(..., min_length=1)
    sha256: str
    role: SourceRole
    sinks: list[LabelledSink] = Field(default_factory=list)

    @field_validator("source_id", "repository", "ref", "upstream_path", "license")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("source fields must be non-empty")
        return value

    @field_validator("commit")
    @classmethod
    def validate_commit(cls, value: str) -> str:
        if _COMMIT_PATTERN.fullmatch(value) is None:
            raise ValueError("commit must be a 40-character lowercase hex SHA")
        return value

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        if _SHA256_PATTERN.fullmatch(value) is None:
            raise ValueError("sha256 must be a 64-character lowercase hex digest")
        return value

    @field_validator("local_path")
    @classmethod
    def validate_local_path(cls, value: str) -> str:
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("local_path must stay inside the dataset directory")
        if path.suffix != ".sol":
            raise ValueError("local_path must name a .sol file")
        return value

    @model_validator(mode="after")
    def validate_labels(self) -> HeldoutSource:
        keys = [sink.key for sink in self.sinks]
        if len(set(keys)) != len(keys):
            raise ValueError(f"duplicate label in {self.source_id}")
        if self.role is SourceRole.CONTROL and self.sinks:
            raise ValueError(f"control source {self.source_id} must not have labelled sinks")
        if self.role is not SourceRole.CONTROL and not self.sinks:
            raise ValueError(f"source {self.source_id} needs at least one labelled sink")
        return self


class HeldoutManifest(StrictAuditModel):
    """All held-out sources and their labels."""

    sources: list[HeldoutSource] = Field(..., min_length=1)

    @model_validator(mode="after")
    def validate_unique_sources(self) -> HeldoutManifest:
        for field_name in ("source_id", "local_path"):
            values = [getattr(source, field_name) for source in self.sources]
            if len(set(values)) != len(values):
                raise ValueError(f"duplicate {field_name} in held-out manifest")
        return self


@dataclass(frozen=True)
class SourceScore:
    """Per-sink outcome for one source."""

    source_id: str
    role: str
    matched: tuple[SinkKey, ...]
    missed: tuple[SinkKey, ...]
    unexpected: tuple[SinkKey, ...]

    @property
    def true_positives(self) -> int:
        return len(self.matched)

    @property
    def false_negatives(self) -> int:
        return len(self.missed)

    @property
    def false_positives(self) -> int:
        return len(self.unexpected)


@dataclass(frozen=True)
class KindScore:
    """Labelled and detected counts for one sink kind."""

    kind: str
    labelled: int
    detected: int


@dataclass(frozen=True)
class HeldoutMetrics:
    """Aggregate per-sink metrics over every held-out source."""

    sources: tuple[SourceScore, ...]

    @property
    def true_positives(self) -> int:
        return sum(source.true_positives for source in self.sources)

    @property
    def false_positives(self) -> int:
        return sum(source.false_positives for source in self.sources)

    @property
    def false_negatives(self) -> int:
        return sum(source.false_negatives for source in self.sources)

    @property
    def labelled(self) -> int:
        return self.true_positives + self.false_negatives

    @property
    def reported(self) -> int:
        return self.true_positives + self.false_positives

    @property
    def recall(self) -> float | None:
        """Share of labelled sinks the scanner reported; ``None`` with no labels."""
        return None if self.labelled == 0 else self.true_positives / self.labelled

    @property
    def precision(self) -> float | None:
        """Share of scanner findings that match a label; ``None`` with no findings."""
        return None if self.reported == 0 else self.true_positives / self.reported

    def by_kind(self) -> tuple[KindScore, ...]:
        """Labelled and detected counts per kind, sorted by kind name."""
        labelled: dict[str, int] = {}
        detected: dict[str, int] = {}
        for source in self.sources:
            for _, kind in source.matched:
                labelled[kind] = labelled.get(kind, 0) + 1
                detected[kind] = detected.get(kind, 0) + 1
            for _, kind in source.missed:
                labelled[kind] = labelled.get(kind, 0) + 1
        return tuple(
            KindScore(kind=kind, labelled=count, detected=detected.get(kind, 0))
            for kind, count in sorted(labelled.items())
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "recall": self.recall,
            "precision": self.precision,
            "by_kind": [score.__dict__ for score in self.by_kind()],
            "sources": [
                {
                    "source_id": source.source_id,
                    "role": source.role,
                    "true_positives": source.true_positives,
                    "false_positives": source.false_positives,
                    "false_negatives": source.false_negatives,
                    "missed": [list(key) for key in source.missed],
                    "unexpected": [list(key) for key in source.unexpected],
                }
                for source in self.sources
            ],
        }


def load_heldout_manifest(path: str | Path = DEFAULT_MANIFEST) -> HeldoutManifest:
    """Load and validate the held-out manifest."""
    manifest_path = Path(path)
    if not manifest_path.is_file():
        raise HeldoutError(f"held-out manifest not found: {manifest_path}")
    try:
        return HeldoutManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise HeldoutError(f"invalid held-out manifest {manifest_path}: {exc}") from exc


def load_verified_source(source: HeldoutSource, dataset_dir: Path = DEFAULT_DATASET) -> str:
    """Return the source text after checking its hash and every label against it."""
    path = dataset_dir / source.local_path
    if not path.is_file():
        raise HeldoutError(f"held-out source not found: {path}")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != source.sha256:
        raise HeldoutError(
            f"sha256 mismatch for {source.source_id}: expected {source.sha256}, got {digest}"
        )
    text = data.decode("utf-8")
    lines = text.splitlines()
    for sink in source.sinks:
        if sink.line > len(lines):
            raise HeldoutError(
                f"label line {sink.line} is past the end of {source.source_id} ({len(lines)} lines)"
            )
        if sink.text not in lines[sink.line - 1]:
            raise HeldoutError(
                f"label text {sink.text!r} is not on line {sink.line} of {source.source_id}"
            )
    return text


def finding_keys(sinks: Iterable[dict[str, str | int]]) -> set[SinkKey]:
    """Reduce scanner sinks to (line, kind) keys; several patterns of one kind collapse."""
    return {
        (
            int(sink["line_number"]),
            map_matched_pattern_to_primitive(str(sink["matched_pattern"])).value,
        )
        for sink in sinks
    }


def score_source(
    *,
    source_id: str,
    role: str,
    labelled: Iterable[SinkKey],
    found: Iterable[SinkKey],
) -> SourceScore:
    """Compare labelled sinks with scanner findings for one source."""
    labelled_keys = set(labelled)
    found_keys = set(found)
    return SourceScore(
        source_id=source_id,
        role=role,
        matched=tuple(sorted(labelled_keys & found_keys)),
        missed=tuple(sorted(labelled_keys - found_keys)),
        unexpected=tuple(sorted(found_keys - labelled_keys)),
    )


def run_heldout_eval(
    manifest_path: str | Path = DEFAULT_MANIFEST,
    dataset_dir: Path | None = None,
) -> HeldoutMetrics:
    """Scan every held-out source and score the findings against its labels."""
    manifest = load_heldout_manifest(manifest_path)
    root = dataset_dir if dataset_dir is not None else Path(manifest_path).resolve().parent
    scores: list[SourceScore] = []
    for source in manifest.sources:
        load_verified_source(source, root)
        sinks = scan_solidity_file(str(root / source.local_path))
        scores.append(
            score_source(
                source_id=source.source_id,
                role=source.role.value,
                labelled=(sink.key for sink in source.sinks),
                found=finding_keys(sinks),
            )
        )
    return HeldoutMetrics(sources=tuple(scores))


def format_rate(rate: float | None) -> str:
    """Format a 0..1 rate as a whole percentage, or ``n/a`` when undefined."""
    return "n/a" if rate is None else f"{rate * 100:.0f}%"


def render_readme_block(metrics: HeldoutMetrics) -> str:
    """Render the README section between the held-out markers."""
    controls = sum(1 for source in metrics.sources if source.role == SourceRole.CONTROL.value)
    lines = [
        README_BLOCK_START,
        "| Held-out metric | Result | Count |",
        "| :--- | :--- | :--- |",
        f"| Sink recall | {format_rate(metrics.recall)} "
        f"| {metrics.true_positives} of {metrics.labelled} labelled sinks reported |",
        f"| Sink precision | {format_rate(metrics.precision)} "
        f"| {metrics.true_positives} of {metrics.reported} findings match a label |",
        f"| Sources | {len(metrics.sources)} | {controls} are controls with no sinks |",
        "",
        "| Sink kind | Labelled | Reported |",
        "| :--- | :--- | :--- |",
    ]
    lines.extend(
        f"| `{score.kind}` | {score.labelled} | {score.detected} |" for score in metrics.by_kind()
    )
    lines.append(README_BLOCK_END)
    return "\n".join(lines)


def replace_readme_block(readme_text: str, block: str) -> str:
    """Swap the held-out section of the README for ``block``."""
    if readme_text.count(README_BLOCK_START) != 1 or readme_text.count(README_BLOCK_END) != 1:
        raise HeldoutError("README must contain exactly one held-out benchmark block")
    start = readme_text.index(README_BLOCK_START)
    end = readme_text.index(README_BLOCK_END) + len(README_BLOCK_END)
    if end <= start:
        raise HeldoutError("held-out benchmark markers are out of order in the README")
    return readme_text[:start] + block + readme_text[end:]


def metrics_json(metrics: HeldoutMetrics) -> str:
    """Serialize metrics for ``--json`` output."""
    return json.dumps(metrics.as_dict(), indent=2)
