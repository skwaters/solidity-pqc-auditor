"""Tests for curated migration-note retrieval."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from llm.reference_notes import (
    GuidanceContext,
    ReferenceNote,
    attach_reference_notes,
    load_reference_notes,
    retrieve_reference_notes,
)
from schemas.audit_schema import PrimitiveType, UsageCategory


def test_ecrecover_retrieves_matching_note_ids() -> None:
    context = retrieve_reference_notes(PrimitiveType.ECRECOVER)
    assert context.notes_attached is True
    assert "note-ecrecover-general" in context.note_ids
    assert all(note_id.startswith("note-") for note_id in context.note_ids)


def test_ecrecover_auth_includes_specific_and_general_notes() -> None:
    context = retrieve_reference_notes(
        PrimitiveType.ECRECOVER,
        UsageCategory.AUTH_SIGNER_CHECK,
    )
    assert "note-ecrecover-auth" in context.note_ids
    assert "note-ecrecover-general" in context.note_ids


def test_unknown_primitive_returns_no_notes() -> None:
    notes = load_reference_notes()
    filtered = [note for note in notes if note.primitive is PrimitiveType.ECRECOVER]
    context = retrieve_reference_notes(PrimitiveType.RSA, notes=filtered)
    assert context.note_ids == []
    assert context.notes_attached is False


def test_note_ids_are_stable_across_loads() -> None:
    first = [note.note_id for note in load_reference_notes()]
    second = [note.note_id for note in load_reference_notes()]
    assert first == second
    assert len(first) == len(set(first))


def test_reference_note_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ReferenceNote.model_validate(
            {
                "note_id": "note-x",
                "primitive": "ECRECOVER",
                "text": "example",
                "extra": True,
            }
        )


def test_guidance_context_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        GuidanceContext.model_validate({"note_ids": [], "notes_attached": False, "extra": 1})


def test_reference_note_rejects_empty_id() -> None:
    with pytest.raises(ValidationError):
        ReferenceNote.model_validate({"note_id": "", "primitive": "ECRECOVER", "text": "example"})


def test_attach_notes_preserves_citation_fields() -> None:
    citations = {
        "file_path": "Auth.sol",
        "line_number": 5,
        "sink_line": "return ecrecover(hash, v, r, s);",
        "context_window": "return ecrecover(hash, v, r, s);",
    }
    attached = attach_reference_notes(citations, retrieve_reference_notes(PrimitiveType.ECRECOVER))
    assert attached["file_path"] == citations["file_path"]
    assert attached["line_number"] == citations["line_number"]
    assert attached["sink_line"] == citations["sink_line"]
    assert attached["context_window"] == citations["context_window"]
    assert attached["notes_attached"] is True


def test_guidance_context_json_round_trip() -> None:
    original = retrieve_reference_notes(PrimitiveType.ECDSA)
    restored = GuidanceContext.model_validate_json(original.model_dump_json())
    assert restored == original
