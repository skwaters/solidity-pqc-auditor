"""Retrieve curated migration notes for a classified primitive."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import Field

from schemas.audit_schema import PrimitiveType, StrictAuditModel, UsageCategory

DEFAULT_NOTES_PATH = Path(__file__).resolve().parent / "notes" / "reference_notes.json"


class ReferenceNote(StrictAuditModel):
    """One curated migration note with a stable identifier."""

    note_id: str = Field(..., min_length=1)
    primitive: PrimitiveType
    usage_category: UsageCategory | None = None
    text: str = Field(..., min_length=1)


class GuidanceContext(StrictAuditModel):
    """Retrieved note identifiers attached to guidance."""

    note_ids: list[str] = Field(default_factory=list)
    notes_attached: bool = False


def load_reference_notes(path: Path | None = None) -> list[ReferenceNote]:
    """Load curated reference notes from disk."""
    notes_path = path or DEFAULT_NOTES_PATH
    payload = json.loads(notes_path.read_text(encoding="utf-8"))
    return [ReferenceNote.model_validate(item) for item in payload]


def retrieve_reference_notes(
    primitive: PrimitiveType | str,
    usage_category: UsageCategory | str | None = None,
    *,
    notes: list[ReferenceNote] | None = None,
) -> GuidanceContext:
    """Return stable note ids for a primitive and optional usage category."""
    catalog = notes if notes is not None else load_reference_notes()
    primitive_value = primitive.value if isinstance(primitive, PrimitiveType) else str(primitive)
    usage_value = (
        usage_category.value
        if isinstance(usage_category, UsageCategory)
        else (str(usage_category) if usage_category is not None else None)
    )

    matched = [note for note in catalog if note.primitive.value == primitive_value]
    if usage_value is not None:
        specific = [
            note
            for note in matched
            if note.usage_category is not None and note.usage_category.value == usage_value
        ]
        general = [note for note in matched if note.usage_category is None]
        chosen = specific + general if specific else general
    else:
        chosen = [note for note in matched if note.usage_category is None] or matched

    note_ids = [note.note_id for note in chosen]
    return GuidanceContext(note_ids=note_ids, notes_attached=bool(note_ids))


def attach_reference_notes(
    finding_citations: dict[str, object],
    context: GuidanceContext,
) -> dict[str, object]:
    """Attach note ids without changing scanner citation fields."""
    attached = dict(finding_citations)
    attached["reference_note_ids"] = list(context.note_ids)
    attached["notes_attached"] = context.notes_attached
    return attached
