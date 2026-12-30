"""Tests for curated migration-note retrieval."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from llm.guidance import schemes_named, standards_named
from llm.reference_notes import (
    MAX_NOTE_CHARS,
    MAX_NOTE_SOURCES,
    GuidanceContext,
    ReferenceNote,
    attach_reference_notes,
    load_reference_notes,
    notes_for_finding,
    retrieve_reference_notes,
)
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    ExpectedSigner,
    PrimitiveType,
    SignatureForm,
    SignerSupport,
    UsageCategory,
)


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


# --- The note schema ---------------------------------------------------------------------

SOURCE = "https://eips.ethereum.org/EIPS/eip-1271"


def _note(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "note_id": "note-demo-one",
        "primitive": "ECRECOVER",
        "text": "A plain fact.",
        "sources": [SOURCE],
        "checked_on": "2026-12-23",
    }
    payload.update(overrides)
    return payload


def test_a_note_round_trips_through_json() -> None:
    note = ReferenceNote.model_validate(_note(usage_category="TOKEN_PERMIT"))
    assert ReferenceNote.model_validate_json(note.model_dump_json()) == note


def test_a_note_may_omit_its_usage_its_sources_and_its_date() -> None:
    note = ReferenceNote.model_validate(
        {"note_id": "note-x", "primitive": "RSA", "text": "A fact."}
    )
    assert note.usage_category is None and note.signer_support is None
    assert note.sources == [] and note.checked_on is None


def test_a_note_accepts_values_at_the_limits() -> None:
    sources = [f"{SOURCE}?page={number}" for number in range(MAX_NOTE_SOURCES)]
    note = ReferenceNote.model_validate(_note(text="t" * MAX_NOTE_CHARS, sources=sources))
    assert len(note.text) == MAX_NOTE_CHARS and len(note.sources) == MAX_NOTE_SOURCES


def test_a_note_may_be_keyed_by_a_signer_answer_or_by_both() -> None:
    by_signer = ReferenceNote.model_validate(_note(primitive=None, signer_support="KEY_ONLY"))
    assert by_signer.primitive is None
    both = ReferenceNote.model_validate(_note(signer_support="NOT_APPLICABLE"))
    assert both.primitive is PrimitiveType.ECRECOVER
    assert both.signer_support is SignerSupport.NOT_APPLICABLE


@pytest.mark.parametrize(
    "overrides",
    [
        {"note_id": "demo"},
        {"note_id": "note-"},
        {"note_id": "note-Demo"},
        {"note_id": "note-demo_one"},
        {"note_id": "note-demo-"},
        {"note_id": "note-demo one"},
        {"note_id": None},
        {"primitive": "SHA256"},
        {"primitive": None},
        {"usage_category": "SIGNING"},
        {"signer_support": "ANYONE"},
        # A note keyed by a signer answer is not also about one usage.
        {"primitive": None, "signer_support": "KEY_ONLY", "usage_category": "TOKEN_PERMIT"},
        {"signer_support": "KEY_ONLY", "usage_category": "TOKEN_PERMIT"},
        {"text": ""},
        {"text": "t" * (MAX_NOTE_CHARS + 1)},
        {"text": "two\nlines"},
        {"text": "two  spaces"},
        {"text": " padded"},
        {"text": "hidden\u200b"},
        {"text": "reversed\u202e"},
        {"text": None},
        {"sources": ["http://eips.ethereum.org/EIPS/eip-1271"]},
        {"sources": ["eips.ethereum.org/EIPS/eip-1271"]},
        {"sources": ["https://eips.ethereum.org"]},
        {"sources": ["javascript:alert(1)"]},
        {"sources": [SOURCE + " and more"]},
        {"sources": [SOURCE + "\n"]},
        {"sources": [SOURCE, SOURCE]},
        {"sources": [f"{SOURCE}?page={number}" for number in range(MAX_NOTE_SOURCES + 1)]},
        {"sources": "not a list"},
        # Sources and the day they were checked are given together.
        {"sources": []},
        {"checked_on": None},
        {"checked_on": "23 December 2026"},
        {"checked_on": "2026-12-32"},
        {"checked_on": "2026-1-5"},
        {"reviewed": True},
    ],
)
def test_a_note_refuses_bad_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ReferenceNote.model_validate(_note(**overrides))


# --- The published notes -----------------------------------------------------------------


# The notes issue #234 corrected, and the day their pages were read again.
NOTES_CORRECTED = dict.fromkeys(
    (
        "note-erc1271-general",
        "note-erc2612-permit-general",
        "note-ecrecover-permit",
        "note-ecdsa-permit",
        # Issue #242 had it name the standardised schemes, and its pages were read again.
        "note-p256-general",
    ),
    "2026-12-27",
)


def test_the_p256_note_names_the_schemes_to_move_to_and_where_they_are_verified() -> None:
    notes = {note.note_id: note for note in load_reference_notes()}
    p256, rsa = notes["note-p256-general"], notes["note-rsa-general"]
    assert "The standardised schemes are ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)." in rsa.text
    # Issue #244: one sentence says who changes, to which scheme and with new keys.
    who_changes = (
        "What has to change is the account contract that calls it: it has to verify a "
        "standardised post-quantum scheme, such as ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), and "
        "its key holders need new keys."
    )
    where_verified = (
        "The account contract verifies the new scheme in its own code, because no precompile "
        "for a post-quantum signature is live on Ethereum mainnet (EIP-8051, for ML-DSA, is a "
        "draft)."
    )
    # The sentences of the note, in their order, and nothing after the last.
    kept = [
        "P-256 (secp256r1) is the curve of passkeys and WebAuthn.",
        "moving to another curve does not help.",
        "Verification runs in the P256VERIFY precompile at 0x100 or in contract code.",
        "A P-256 verifier cannot be turned into a verifier for another scheme, so it is not the "
        "verifier that is updated.",
        who_changes,
        where_verified,
        "The contracts that call that account do not change.",
    ]
    places = [p256.text.index(sentence) for sentence in kept]
    assert places == sorted(places)
    assert p256.text.endswith(" ".join(kept[2:]))
    # The schemes are named once, in the sentence that says who changes.
    assert p256.text.count("ML-DSA (FIPS 204)") == 1 and p256.text.count("SLH-DSA") == 1
    assert "The standardised schemes are" not in p256.text
    assert p256.sources == [
        "https://eips.ethereum.org/EIPS/eip-7951",
        "https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7212.md",
        "https://starkware.co/blog/is-starknet-post-quantum-secure/",
        "https://csrc.nist.gov/pubs/fips/204/final",
        "https://csrc.nist.gov/pubs/fips/205/final",
        "https://eips.ethereum.org/EIPS/eip-8051",
    ]
    # Issue #244 reworded the note and stated nothing new, so no page was read again for it.
    assert p256.checked_on == "2026-12-27"
    # Every page the statements of issue #242 rest on is one the RSA or the signer note cites.
    assert set(p256.sources[3:5]) <= set(rsa.sources)
    assert p256.sources[5] in notes["note-signer-key-or-contract"].sources
    # It names no scheme that is not a final standard.
    assert not any(name in p256.text for name in ("Falcon", "FN-DSA", "FIPS 206", "EIP-8052"))


def test_every_published_note_is_sourced_and_dated() -> None:
    notes = load_reference_notes()
    assert len(notes) == 27
    for note in notes:
        assert note.sources, note.note_id
        checked = "2026-12-26" if note.narrowed else "2026-12-23"
        assert note.checked_on == NOTES_CORRECTED.get(note.note_id, checked), note.note_id
        assert len(note.text) >= 100, note.note_id


def test_the_first_fifteen_published_ids_are_the_ones_older_findings_cite() -> None:
    assert [note.note_id for note in load_reference_notes()][:15] == [
        "note-ecrecover-auth",
        "note-ecrecover-general",
        "note-ecdsa-general",
        "note-signature-checker",
        "note-p256-general",
        "note-rsa-general",
        "note-bn254-general",
        "note-bls12-general",
        "note-modexp-general",
        "note-erc1271-general",
        "note-erc2612-permit-general",
        "note-erc721-permit-general",
        "note-permit2-general",
        "note-erc4337-validation-general",
        "note-erc4337-aggregator-general",
    ]


def test_every_signer_answer_the_scanner_settles_has_a_note() -> None:
    by_signer = {
        note.signer_support
        for note in load_reference_notes()
        if note.primitive is None and note.signer_support is not None
    }
    assert set(SETTLED_DIFFICULTY) <= by_signer


def test_the_standards_and_schemes_the_published_notes_name_are_the_ones_checked() -> None:
    """Each was read on its own page on the checked day. A new one is added here on purpose."""
    notes = load_reference_notes()
    standards = set().union(*(standards_named(note.text) for note in notes))
    assert sorted(standards, key=int) == [
        "204", "205", "721", "1271", "2612", "4337", "7597", "7766", "7913", "8051", "8052",
        "8141",
    ]  # fmt: skip
    schemes = set().union(*(schemes_named(note.text) for note in notes))
    assert sorted(schemes) == ["Falcon", "ML-DSA", "SLH-DSA", "STARK"]


# --- Which notes a finding is shown ------------------------------------------------------


def test_a_finding_is_shown_its_primitive_s_notes_then_its_signer_answer_s() -> None:
    shown = notes_for_finding(
        PrimitiveType.ECRECOVER, UsageCategory.AUTH_SIGNER_CHECK, SignerSupport.KEY_ONLY
    )
    assert [note.note_id for note in shown] == [
        "note-ecrecover-auth",
        "note-ecrecover-general",
        "note-signer-key-only",
        "note-account-migration-plan",
    ]


def test_a_permit_inside_a_token_is_shown_the_note_about_v_r_s_first() -> None:
    for primitive, first in (
        (PrimitiveType.ECRECOVER, "note-ecrecover-permit"),
        (PrimitiveType.ECDSA, "note-ecdsa-permit"),
    ):
        shown = notes_for_finding(primitive, UsageCategory.TOKEN_PERMIT, SignerSupport.KEY_ONLY)
        assert shown[0].note_id == first
        assert "takes the signature as bytes" in shown[0].text
        other = notes_for_finding(primitive, UsageCategory.OTHER, SignerSupport.KEY_ONLY)
        assert first not in [note.note_id for note in other]


def test_a_signer_answer_with_no_note_adds_none() -> None:
    shown = notes_for_finding(PrimitiveType.RSA, UsageCategory.OTHER, SignerSupport.NOT_ASSESSED)
    assert [note.note_id for note in shown] == ["note-rsa-general"]


def test_a_note_for_a_primitive_under_one_signer_answer_replaces_the_primitive_s_notes() -> None:
    """ecrecover with a zero hash checks no signer, so the signer notes would mislead."""
    shown = notes_for_finding(
        PrimitiveType.ECRECOVER, UsageCategory.AUTH_SIGNER_CHECK, SignerSupport.NOT_APPLICABLE
    )
    assert [note.note_id for note in shown] == ["note-ecrecover-point-multiplication"]
    assert "ERC-1271 do not apply" in shown[0].text
    # It is not shown for the same primitive under another answer, or for another primitive.
    for support in SignerSupport:
        if support is not SignerSupport.NOT_APPLICABLE:
            ids = [
                note.note_id for note in notes_for_finding(PrimitiveType.ECRECOVER, None, support)
            ]
            assert "note-ecrecover-point-multiplication" not in ids
    p256 = notes_for_finding(PrimitiveType.P256, None, SignerSupport.NOT_APPLICABLE)
    assert [note.note_id for note in p256] == ["note-p256-general"]


def test_a_note_for_one_signer_answer_is_left_out_of_plain_retrieval() -> None:
    for usage in (None, UsageCategory.AUTH_SIGNER_CHECK, UsageCategory.TOKEN_PERMIT):
        ids = retrieve_reference_notes(PrimitiveType.ECRECOVER, usage).note_ids
        assert "note-ecrecover-point-multiplication" not in ids
        assert "note-ecrecover-general" in ids


def test_notes_for_a_finding_come_from_the_catalog_it_is_given() -> None:
    catalog = [
        ReferenceNote(note_id="note-a", primitive=PrimitiveType.RSA, text="About RSA."),
        ReferenceNote(note_id="note-b", signer_support=SignerSupport.KEY_ONLY, text="Key only."),
        ReferenceNote(note_id="note-c", signer_support=SignerSupport.CONTRACT_ONLY, text="No."),
        ReferenceNote(
            note_id="note-d",
            primitive=PrimitiveType.P256,
            signer_support=SignerSupport.KEY_ONLY,
            text="Both.",
        ),
    ]
    shown = notes_for_finding(PrimitiveType.RSA, None, SignerSupport.KEY_ONLY, notes=catalog)
    assert [note.note_id for note in shown] == ["note-a", "note-b"]
    exact = notes_for_finding(PrimitiveType.P256, None, SignerSupport.KEY_ONLY, notes=catalog)
    assert [note.note_id for note in exact] == ["note-d"]
    assert (
        notes_for_finding(
            PrimitiveType.MODEXP_PRECOMPILE, None, SignerSupport.NOT_REACHED, notes=catalog
        )
        == []
    )


def test_the_note_limits_are_the_documented_ones() -> None:
    assert (MAX_NOTE_CHARS, MAX_NOTE_SOURCES) == (800, 6)
    with pytest.raises(ValidationError):
        ReferenceNote.model_validate(_note(text="t" * 801))
    with pytest.raises(ValidationError):
        ReferenceNote.model_validate(
            _note(sources=[f"{SOURCE}?page={number}" for number in range(7)])
        )


def test_a_signer_answer_s_notes_do_not_include_a_note_for_another_primitive() -> None:
    """A note for one primitive under one signer answer is shown for that primitive alone."""
    catalog = [
        ReferenceNote(note_id="note-a", primitive=PrimitiveType.RSA, text="About RSA."),
        ReferenceNote(note_id="note-b", signer_support=SignerSupport.KEY_ONLY, text="Key only."),
        ReferenceNote(
            note_id="note-d",
            primitive=PrimitiveType.P256,
            signer_support=SignerSupport.KEY_ONLY,
            text="P-256 with a key only.",
        ),
    ]
    shown = notes_for_finding(PrimitiveType.RSA, None, SignerSupport.KEY_ONLY, notes=catalog)
    assert [note.note_id for note in shown] == ["note-a", "note-b"]


# --- Notes for what the scanner read about a key-only check ------------------------------


def _narrowed(**overrides: object) -> dict[str, object]:
    payload = _note(primitive=None, signer_support="KEY_ONLY")
    payload.update(overrides)
    return payload


def test_a_note_names_no_expected_signer_or_signature_form_unless_it_says_so() -> None:
    note = ReferenceNote.model_validate(_note())
    assert note.expected_signer is None
    assert note.signature_form is None
    assert note.narrowed is False
    assert all(note.fits(signer, form) for signer in ExpectedSigner for form in SignatureForm)


@pytest.mark.parametrize(
    ("signer", "form"),
    [
        ("NAMED", None),
        ("FROM_SIGNATURE", None),
        (None, "BYTES"),
        (None, "FIXED_VALUES"),
        ("FROM_SIGNATURE", "FIXED_VALUES"),
    ],
)
def test_a_narrowed_note_round_trips_and_fits_only_what_it_names(
    signer: str | None, form: str | None
) -> None:
    note = ReferenceNote.model_validate(_narrowed(expected_signer=signer, signature_form=form))
    assert note.narrowed is True
    assert ReferenceNote.model_validate_json(note.model_dump_json()) == note
    fits = {
        (read_signer.value, read_form.value)
        for read_signer in ExpectedSigner
        for read_form in SignatureForm
        if note.fits(read_signer, read_form)
    }
    assert fits == {
        (read_signer.value, read_form.value)
        for read_signer in ExpectedSigner
        for read_form in SignatureForm
        if signer in (None, read_signer.value) and form in (None, read_form.value)
    }
    assert ("NOT_READ", "NOT_READ") not in fits


@pytest.mark.parametrize("field", ["expected_signer", "signature_form"])
@pytest.mark.parametrize("value", ["", "named", "KEY_ONLY", "V_R_S", 1, ["NAMED"]])
def test_a_narrowed_note_refuses_a_value_the_scanner_does_not_write(
    field: str, value: object
) -> None:
    with pytest.raises(ValidationError):
        ReferenceNote.model_validate(_narrowed(**{field: value}))


@pytest.mark.parametrize("field", ["expected_signer", "signature_form"])
def test_a_note_cannot_be_keyed_by_a_value_the_scanner_did_not_read(field: str) -> None:
    with pytest.raises(ValidationError, match="did not read"):
        ReferenceNote.model_validate(_narrowed(**{field: "NOT_READ"}))


@pytest.mark.parametrize(
    "keys",
    [
        {"primitive": "ECRECOVER", "signer_support": "KEY_ONLY"},
        {"primitive": "ECRECOVER", "signer_support": None},
        {"primitive": None, "signer_support": "KEY_OR_CONTRACT"},
        {"primitive": None, "signer_support": "CONTRACT_ONLY"},
        {"primitive": None, "signer_support": "NOT_APPLICABLE"},
    ],
)
@pytest.mark.parametrize("narrowing", [{"expected_signer": "NAMED"}, {"signature_form": "BYTES"}])
def test_a_narrowed_note_is_keyed_by_the_key_only_answer_and_no_primitive(
    keys: dict[str, object], narrowing: dict[str, object]
) -> None:
    with pytest.raises(ValidationError, match="key-only signer answer"):
        ReferenceNote.model_validate(_note(**keys, **narrowing))


CATALOG = [
    ReferenceNote(note_id="note-a", primitive=PrimitiveType.ECDSA, text="About ECDSA."),
    ReferenceNote(note_id="note-b", signer_support=SignerSupport.KEY_ONLY, text="Key only."),
    ReferenceNote(
        note_id="note-c",
        signer_support=SignerSupport.KEY_ONLY,
        expected_signer=ExpectedSigner.FROM_SIGNATURE,
        text="No address to ask.",
    ),
    ReferenceNote(
        note_id="note-d",
        signer_support=SignerSupport.KEY_ONLY,
        signature_form=SignatureForm.FIXED_VALUES,
        text="Cannot carry more.",
    ),
    ReferenceNote(
        note_id="note-e",
        signer_support=SignerSupport.KEY_ONLY,
        expected_signer=ExpectedSigner.NAMED,
        signature_form=SignatureForm.BYTES,
        text="Ask the named signer.",
    ),
]


@pytest.mark.parametrize(
    ("signer", "form", "expected"),
    [
        ("NOT_READ", "NOT_READ", ["note-a", "note-b"]),
        ("FROM_SIGNATURE", "NOT_READ", ["note-a", "note-b", "note-c"]),
        ("FROM_SIGNATURE", "BYTES", ["note-a", "note-b", "note-c"]),
        ("FROM_SIGNATURE", "FIXED_VALUES", ["note-a", "note-b", "note-c", "note-d"]),
        ("NAMED", "FIXED_VALUES", ["note-a", "note-b", "note-d"]),
        ("NOT_READ", "FIXED_VALUES", ["note-a", "note-b", "note-d"]),
        ("NAMED", "BYTES", ["note-a", "note-b", "note-e"]),
        ("NAMED", "NOT_READ", ["note-a", "note-b"]),
        ("NOT_READ", "BYTES", ["note-a", "note-b"]),
    ],
)
def test_a_narrowed_note_is_shown_only_for_what_the_scanner_read(
    signer: str, form: str, expected: list[str]
) -> None:
    shown = notes_for_finding(
        PrimitiveType.ECDSA,
        None,
        SignerSupport.KEY_ONLY,
        expected_signer=ExpectedSigner(signer),
        signature_form=SignatureForm(form),
        notes=CATALOG,
    )
    assert [note.note_id for note in shown] == expected


def test_a_finding_the_scanner_read_nothing_about_is_shown_no_narrowed_note() -> None:
    plain = notes_for_finding(PrimitiveType.ECDSA, None, SignerSupport.KEY_ONLY, notes=CATALOG)
    assert [note.note_id for note in plain] == ["note-a", "note-b"]
    for primitive in PrimitiveType:
        for usage in (None, *UsageCategory):
            for support in SignerSupport:
                assert not any(
                    note.narrowed for note in notes_for_finding(primitive, usage, support)
                )


def test_a_narrowed_note_is_not_shown_under_another_signer_answer() -> None:
    for support in SignerSupport:
        shown = notes_for_finding(
            PrimitiveType.ECDSA,
            None,
            support,
            expected_signer=ExpectedSigner.FROM_SIGNATURE,
            signature_form=SignatureForm.FIXED_VALUES,
        )
        assert any(note.narrowed for note in shown) == (support is SignerSupport.KEY_ONLY)


def test_a_narrowed_note_is_left_out_of_plain_retrieval() -> None:
    for primitive in PrimitiveType:
        for usage in (None, *UsageCategory):
            ids = retrieve_reference_notes(primitive, usage).note_ids
            assert not any(note_id.startswith("note-key-check-") for note_id in ids)


def test_the_two_published_notes_on_a_key_check_say_what_a_fix_needs_first() -> None:
    shown = notes_for_finding(
        PrimitiveType.ECRECOVER,
        UsageCategory.AUTH_SIGNER_CHECK,
        SignerSupport.KEY_ONLY,
        expected_signer=ExpectedSigner.FROM_SIGNATURE,
        signature_form=SignatureForm.FIXED_VALUES,
    )
    assert [note.note_id for note in shown] == [
        "note-ecrecover-auth",
        "note-ecrecover-general",
        "note-signer-key-only",
        "note-account-migration-plan",
        "note-key-check-signer-from-signature",
        "note-key-check-fixed-values",
    ]
    from_signature, fixed = shown[-2:]
    assert "cannot be put in its place as the code stands" in from_signature.text
    assert "takes the signer's address as an argument" in from_signature.text
    assert "as an address or as an index into the registered signers" in from_signature.text
    assert "needs a parameter that takes the signature as bytes" in fixed.text
    assert "2,420 bytes (FIPS 204)" in fixed.text
    assert standards_named(from_signature.text) == {"1271"}
    assert standards_named(fixed.text) == {"1271", "204"}
    assert schemes_named(fixed.text) == {"ML-DSA"}


# --- The notes issue #234 corrected ------------------------------------------------------

ERC7597_PAGE = "https://eips.ethereum.org/EIPS/eip-7597"
SAFE_VALIDATOR = (
    "https://raw.githubusercontent.com/safe-global/safe-smart-account/{}/contracts/"
    "interfaces/ISignatureValidator.sol"
)


def _published(note_id: str) -> ReferenceNote:
    (note,) = [note for note in load_reference_notes() if note.note_id == note_id]
    return note


def test_the_erc1271_note_gives_both_forms_of_the_call_and_who_calls_the_earlier_one() -> None:
    note = _published("note-erc1271-general")
    assert "isValidSignature(hash, signature), with a 32-byte hash" in note.text
    assert "accepts the magic value 0x1626ba7e" in note.text
    assert (
        "passes the signed data as bytes where the hash is now and accepts 0x20c13b0b" in note.text
    )
    assert "Safe 1.4.1 does, and Safe 1.5.0 calls the form the standard defines" in note.text
    assert "A signer contract has to answer the form its caller makes." in note.text
    # What the note said before is still there: the caller does not choose the scheme.
    assert "The call site needs no change to accept a post-quantum scheme" in note.text
    assert note.sources == [
        "https://eips.ethereum.org/EIPS/eip-1271",
        SAFE_VALIDATOR.format("v1.4.1"),
        SAFE_VALIDATOR.format("v1.5.0"),
    ]
    assert standards_named(note.text) == {"1271"}


@pytest.mark.parametrize(
    "note_id", ["note-erc2612-permit-general", "note-ecrecover-permit", "note-ecdsa-permit"]
)
def test_each_permit_note_names_the_draft_that_defines_a_permit_taking_bytes(note_id: str) -> None:
    note = _published(note_id)
    assert "The draft ERC-7597 defines" in note.text
    assert "permit(owner, spender, value, deadline, signature)" in note.text
    assert "which asks an owner that is a contract through ERC-1271" in note.text
    assert ERC7597_PAGE in note.sources
    assert "https://eips.ethereum.org/EIPS/eip-1271" in note.sources
    assert "7597" in standards_named(note.text)
    assert len(note.text) <= MAX_NOTE_CHARS


def test_the_note_on_a_call_to_a_permit_says_the_token_has_to_have_the_function() -> None:
    note = _published("note-erc2612-permit-general")
    assert note.text.endswith("This code can call it only on a token that has it.")
    assert "DAI-style" in note.text


def test_the_two_notes_on_a_token_s_own_permit_say_the_same() -> None:
    assert _published("note-ecrecover-permit").text == _published("note-ecdsa-permit").text


@pytest.mark.parametrize("note_id", ["note-ecrecover-permit", "note-ecdsa-permit"])
def test_a_note_on_a_token_s_own_permit_does_not_say_every_permit_takes_v_r_s(
    note_id: str,
) -> None:
    """Regression: the note said "The function takes the signature as v, r and s".

    It is shown for every token permit that recovers a key, and a permit can take the
    signature as bytes. Guidance written from it told such a permit to add a function
    that takes bytes (the first run of issue #234).
    """
    text = _published(note_id).text
    assert "The function takes the signature as v, r and s" not in text
    assert text.startswith(
        "In a token's own ERC-2612 permit function that takes the signature as v, r and s, "
    )
    assert "so such a token also needs a new permit function that does" in text
    assert (
        "A permit that already takes the signature as bytes needs only its check changed." in text
    )
    assert "approves on-chain with approve, which needs no signature" in text


def test_only_the_findings_shown_a_permit_note_may_name_erc_7597() -> None:
    permit = notes_for_finding(
        PrimitiveType.ECDSA, UsageCategory.TOKEN_PERMIT, SignerSupport.KEY_ONLY
    )
    other = notes_for_finding(
        PrimitiveType.ECDSA, UsageCategory.AUTH_SIGNER_CHECK, SignerSupport.KEY_ONLY
    )
    called = notes_for_finding(
        PrimitiveType.ERC2612_PERMIT, UsageCategory.TOKEN_PERMIT, SignerSupport.CALLEE_DECIDES
    )
    assert "7597" in standards_named(" ".join(note.text for note in permit))
    assert "7597" in standards_named(" ".join(note.text for note in called))
    assert "7597" not in standards_named(" ".join(note.text for note in other))
