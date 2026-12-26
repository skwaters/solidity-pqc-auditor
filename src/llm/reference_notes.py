"""Retrieve curated migration notes for a classified primitive.

A note is keyed either by the primitive a finding depends on or by what the scanner
found about the signer. A note about a key-only check can be narrowed to what the
scanner read about it: whether the code names the signer it expects, and how the
signature reaches the function (``scanner.key_check``). Each note names the pages
its facts were checked against and the day they were checked. The notes are the only
source of facts the guidance step (``llm.guidance``) may draw on.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from pydantic import Field, field_validator, model_validator

from schemas.audit_schema import (
    ExpectedSigner,
    PrimitiveType,
    SignatureForm,
    SignerSupport,
    StrictAuditModel,
    UsageCategory,
)

DEFAULT_NOTES_PATH = Path(__file__).resolve().parent / "notes" / "reference_notes.json"
MAX_NOTE_CHARS = 800
MAX_NOTE_SOURCES = 6
_SOURCE_PATTERN = re.compile(r"https://[A-Za-z0-9.-]+\.[a-z]{2,}/[!-~]*")
_NOTE_ID_PATTERN = re.compile(r"note-[a-z0-9]+(-[a-z0-9]+)*")


class ReferenceNote(StrictAuditModel):
    """One curated migration note with a stable identifier.

    A note is about a primitive, or about what follows from the scanner's signer answer.
    A note with both is about that primitive under that signer answer only: the guidance
    step shows it in place of the primitive's other notes (``notes_for_finding``).

    A note about the key-only answer may also name what the scanner read about the
    check: ``expected_signer``, ``signature_form`` or both. It is then shown only for a
    finding the scanner read those values for.
    """

    note_id: str = Field(..., min_length=1)
    primitive: PrimitiveType | None = None
    usage_category: UsageCategory | None = None
    signer_support: SignerSupport | None = None
    expected_signer: ExpectedSigner | None = None
    signature_form: SignatureForm | None = None
    text: str = Field(..., min_length=1, max_length=MAX_NOTE_CHARS)
    sources: list[str] = Field(default_factory=list, max_length=MAX_NOTE_SOURCES)
    checked_on: str | None = None

    @field_validator("note_id")
    @classmethod
    def _id_is_a_plain_name(cls, value: str) -> str:
        if _NOTE_ID_PATTERN.fullmatch(value) is None:
            raise ValueError("note_id must be 'note-' followed by lowercase words joined by '-'")
        return value

    @field_validator("text")
    @classmethod
    def _text_is_one_plain_line(cls, value: str) -> str:
        if value != " ".join(value.split()) or not value.isprintable():
            raise ValueError("text must be one plain line")
        return value

    @field_validator("sources")
    @classmethod
    def _sources_are_https_pages(cls, value: list[str]) -> list[str]:
        for source in value:
            if _SOURCE_PATTERN.fullmatch(source) is None:
                raise ValueError("a source must be an https URL")
        if len(set(value)) != len(value):
            raise ValueError("a source is listed twice")
        return value

    @field_validator("checked_on")
    @classmethod
    def _date_is_iso(cls, value: str | None) -> str | None:
        if value is not None and date.fromisoformat(value).isoformat() != value:
            raise ValueError("checked_on must be a date written YYYY-MM-DD")
        return value

    @model_validator(mode="after")
    def _key_and_sources_agree(self) -> ReferenceNote:
        if self.primitive is None and self.signer_support is None:
            raise ValueError("a note is keyed by a primitive, by a signer answer, or by both")
        if self.signer_support is not None and self.usage_category is not None:
            raise ValueError("a note keyed by a signer answer has no usage category")
        if bool(self.sources) != (self.checked_on is not None):
            raise ValueError("sources and checked_on are given together")
        if self.narrowed:
            if self.primitive is not None or self.signer_support is not SignerSupport.KEY_ONLY:
                raise ValueError(
                    "a note that names an expected signer or a signature form is keyed by "
                    "the key-only signer answer and by no primitive"
                )
            if (
                self.expected_signer is ExpectedSigner.NOT_READ
                or self.signature_form is SignatureForm.NOT_READ
            ):
                raise ValueError("a note cannot be keyed by a value the scanner did not read")
        return self

    @property
    def narrowed(self) -> bool:
        """Whether the note is only for a key-only check the scanner read something about."""
        return self.expected_signer is not None or self.signature_form is not None

    def fits(self, expected_signer: ExpectedSigner, signature_form: SignatureForm) -> bool:
        """Whether what the scanner read about a key-only check is what the note is about."""
        return self.expected_signer in (None, expected_signer) and self.signature_form in (
            None,
            signature_form,
        )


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

    # A note that also names a signer answer is for the guidance step alone.
    matched = [
        note
        for note in catalog
        if note.primitive is not None
        and note.primitive.value == primitive_value
        and note.signer_support is None
    ]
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


def notes_for_finding(
    primitive: PrimitiveType,
    usage_category: UsageCategory | None,
    signer_support: SignerSupport,
    *,
    expected_signer: ExpectedSigner = ExpectedSigner.NOT_READ,
    signature_form: SignatureForm = SignatureForm.NOT_READ,
    notes: list[ReferenceNote] | None = None,
) -> list[ReferenceNote]:
    """Return the notes the guidance step is shown for a finding, in the catalog's order.

    Where a note is about this primitive under this signer answer, only such notes are
    returned: the primitive's other notes describe a use the scanner found is not the one
    here. Otherwise they are the notes about the primitive (those for its usage first, as
    ``retrieve_reference_notes`` orders them) and then the notes about the scanner's
    signer answer. Of those, a note that names an expected signer or a signature form is
    left out unless the scanner read that value for this finding.
    """
    catalog = notes if notes is not None else load_reference_notes()
    exact = [
        note
        for note in catalog
        if note.primitive is primitive and note.signer_support is signer_support
    ]
    if exact:
        return exact
    by_id = {note.note_id: note for note in catalog}
    about_primitive = retrieve_reference_notes(primitive, usage_category, notes=catalog).note_ids
    about_signer = [
        note
        for note in catalog
        if note.primitive is None
        and note.signer_support is signer_support
        and note.fits(expected_signer, signature_form)
    ]
    return [by_id[note_id] for note_id in about_primitive] + about_signer
