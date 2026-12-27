"""Strict Pydantic contracts for cryptographic audit findings and reports.

These models are shared between the deterministic scanner outputs and the LLM
classifier. No LLM SDK imports belong in this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import TypedDict

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_SIGNER_NOTE_CHARS = 600
"""Longest signer note. The scanner writes two sentences and cuts a long name."""

MAX_KEY_CHECK_NOTE_CHARS = 600
"""Longest key check note. The scanner writes three sentences and cuts a long name."""

MAX_KEY_CHECK_CALL_CHARS = 500
"""Longest key check call. The scanner writes two sentences around three names of at
most 64 characters, and writes none where a name is longer."""


class StrictAuditModel(BaseModel):
    """Base model that rejects unknown fields (important for LLM JSON)."""

    model_config = ConfigDict(extra="forbid")


class PrimitiveType(StrEnum):
    """Quantum-vulnerable cryptographic dependency detected in Solidity.

    Most members name a primitive the contract verifies itself. The last six are
    indirect: another contract verifies the signature.

    * ``ERC1271``: the signer contract validates, so it chooses the scheme.
    * ``ERC2612_PERMIT``: an ERC-20 permit that passes ``v, r, s``, so the token
      verifies secp256k1 ECDSA. This covers ERC-2612 and the DAI-style permit that
      predates it.
    * ``ERC721_PERMIT``: an ERC-721 permit that passes ``v, r, s``, as Uniswap v3
      positions do. The interface carries an ECDSA signature. It is kept apart from
      ``ERC2612_PERMIT`` because the approval is for one token id, not an amount.
    * ``PERMIT2``: a call to Uniswap Permit2 that passes a signature as ``bytes``.
      Permit2 checks ECDSA for an externally owned account and ERC-1271 for a
      contract, so the interface does not fix the scheme.
    * ``ERC4337_VALIDATION``: an ERC-4337 ``validateUserOp`` call on an account or
      ``validatePaymasterUserOp`` call on a paymaster, as an EntryPoint makes. The
      contract called approves for itself and chooses the scheme.
    * ``ERC4337_AGGREGATOR``: an ERC-4337 ``validateSignatures`` call on an
      aggregator, which checks the signatures of several user operations at once
      with a scheme of its own.
    """

    ECRECOVER = "ECRECOVER"
    ECDSA = "ECDSA"
    SIGNATURE_CHECKER = "SIGNATURE_CHECKER"
    P256 = "P256"
    RSA = "RSA"
    BN254_PRECOMPILE = "BN254_PRECOMPILE"
    BLS12_PRECOMPILE = "BLS12_PRECOMPILE"
    MODEXP_PRECOMPILE = "MODEXP_PRECOMPILE"
    ERC1271 = "ERC1271"
    ERC2612_PERMIT = "ERC2612_PERMIT"
    ERC721_PERMIT = "ERC721_PERMIT"
    PERMIT2 = "PERMIT2"
    ERC4337_VALIDATION = "ERC4337_VALIDATION"
    ERC4337_AGGREGATOR = "ERC4337_AGGREGATOR"


class UsageCategory(StrEnum):
    """Business-logic usage of a detected cryptographic sink."""

    AUTH_SIGNER_CHECK = "AUTH_SIGNER_CHECK"
    ZK_PROOF_VERIFICATION = "ZK_PROOF_VERIFICATION"
    TOKEN_PERMIT = "TOKEN_PERMIT"
    MULTISIG_THRESHOLD = "MULTISIG_THRESHOLD"
    OTHER = "OTHER"


class MigrationDifficulty(StrEnum):
    """How far a change reaches before the line can accept a post-quantum signer or proof.

    The value has a fixed meaning only where the scanner settles it: by its signer
    answer (``SETTLED_DIFFICULTY``), or, for a line that checks no account's signature,
    by the kind of line (``SETTLED_WITHOUT_SIGNER``):

    * ``LOW``: no change to this code. It already accepts a contract signer through
      ERC-1271, so a signer can move to an account contract that verifies another scheme.
    * ``MEDIUM``: the check on this line cannot be kept and its key holders need new
      keys, but the scanner traces no account's signature to it, so no account has to
      move. A P-256 or RSA check against a key passed to it.
    * ``HIGH``: this code has to change, and so does something outside it: the signers'
      accounts, the interface two contracts share, or a proof system and its prover.
    * ``UNKNOWN``: what the callers accept is in other files, or, for modular
      exponentiation, it depends on what the result is used for.

    Anywhere else the value is a model's estimate of the effort. The model is given no
    definition, and two models asked about the same line often give different values
    (``evals/classification/README.md``).

    The scale measures reach, not cost. It does not say whether a contract can be
    upgraded, how many signers there are, or what a post-quantum check costs in gas.
    """

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    UNKNOWN = "UNKNOWN"


class SignerSupport(StrEnum):
    """Which signers a signature check can accept, as the scanner works it out.

    The values are those of ``scanner.signer_support``, which says how each is
    reached. No model call takes part.

    * ``KEY_ONLY``: an external or public function reaches this key recovery and
      no ERC-1271 check. A contract account cannot be the recovered signer.
    * ``CONTRACT_ONLY``: an external or public function reaches this ERC-1271
      check and no key recovery.
    * ``KEY_OR_CONTRACT``: the call accepts either, or the code that reaches the
      line also reaches a check of the other kind.
    * ``CONTRACT_FIXED_LENGTH``: a contract signer is asked, but the code hands it
      a signature that can only be 64 or 65 bytes long, as where the signature
      is packed from ``r, s, v``. No longer signature can reach the signer.
    * ``CALLERS_UNKNOWN``: no external or public function in the file reaches the
      line, as in a library scanned on its own.
    * ``NOT_REACHED``: in the sources of a deployed contract, no external or
      public function of that contract reaches the line.
    * ``CALLEE_DECIDES``: ``v, r, s`` are passed to another contract.
    * ``NOT_APPLICABLE``: not a check of an account's signature.
    * ``NOT_ASSESSED``: the scanner gave no answer.
    """

    KEY_ONLY = "KEY_ONLY"
    CONTRACT_ONLY = "CONTRACT_ONLY"
    KEY_OR_CONTRACT = "KEY_OR_CONTRACT"
    CONTRACT_FIXED_LENGTH = "CONTRACT_FIXED_LENGTH"
    CALLERS_UNKNOWN = "CALLERS_UNKNOWN"
    NOT_REACHED = "NOT_REACHED"
    CALLEE_DECIDES = "CALLEE_DECIDES"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_ASSESSED = "NOT_ASSESSED"


class SignerOrder(StrEnum):
    """Which check a line that accepts a key holder or a contract signer tries first.

    The values are those of ``scanner.check_order``, which says how each is
    read. No model call takes part.

    * ``KEY_FIRST``: the key recovery comes before the ERC-1271 check, and no test
      of an account's code comes before it. A key holder's signature passes
      whether or not the address has code.
    * ``CODE_FIRST``: a test of an account's code comes before both checks, as
      where an address with code is asked through ERC-1271 and its key is not tried.
    * ``NOT_READ``: no order was read. Every finding that is not
      ``KEY_OR_CONTRACT`` has this value.
    """

    KEY_FIRST = "KEY_FIRST"
    CODE_FIRST = "CODE_FIRST"
    NOT_READ = "NOT_READ"


class ExpectedSigner(StrEnum):
    """Whether a key-only check names the signer it expects, as the scanner reads it.

    The values are those of ``scanner.key_check``, which says how each is read
    and what is not. No model call takes part.

    * ``NAMED``: the recovered address is required to equal one plain name, so
      the code holds an address that could be asked through ERC-1271.
    * ``FROM_SIGNATURE``: the recovered address is used to look something up and
      is required to equal no name. The signature is the only thing that says
      who signed, so there is no address to ask.
    * ``NOT_READ``: neither was read. Every finding that is not a key recovery
      answered ``KEY_ONLY`` has this value.
    """

    NAMED = "NAMED"
    FROM_SIGNATURE = "FROM_SIGNATURE"
    NOT_READ = "NOT_READ"


class SignatureForm(StrEnum):
    """How the signature reaches a key-only check, as the scanner reads it.

    Read for a function that an account or another contract can call directly
    (``scanner.key_check``). No model call takes part.

    * ``BYTES``: the function takes the signature as one ``bytes`` parameter,
      which can be of any length.
    * ``FIXED_VALUES``: the function takes it as 32-byte values, ``r`` and ``s``,
      so a call to the function cannot carry a longer signature.
    * ``NOT_READ``: neither was read. Every finding that is not a key recovery
      answered ``KEY_ONLY`` has this value.
    """

    BYTES = "BYTES"
    FIXED_VALUES = "FIXED_VALUES"
    NOT_READ = "NOT_READ"


SETTLED_DIFFICULTY: dict[SignerSupport, MigrationDifficulty] = {
    SignerSupport.KEY_OR_CONTRACT: MigrationDifficulty.LOW,
    SignerSupport.CONTRACT_ONLY: MigrationDifficulty.LOW,
    SignerSupport.KEY_ONLY: MigrationDifficulty.HIGH,
    SignerSupport.CALLEE_DECIDES: MigrationDifficulty.HIGH,
    SignerSupport.CONTRACT_FIXED_LENGTH: MigrationDifficulty.HIGH,
    SignerSupport.CALLERS_UNKNOWN: MigrationDifficulty.UNKNOWN,
}
"""The migration difficulty that follows from the scanner's signer answer alone.

Every other answer settles nothing, and the difficulty is then a model's estimate.
"""

SETTLED_DIFFICULTY_REASONS: dict[SignerSupport, str] = {
    SignerSupport.KEY_OR_CONTRACT: (
        "A contract signer is accepted here, so this code need not change: a signer can "
        "move to an account contract that verifies another scheme."
    ),
    SignerSupport.CONTRACT_ONLY: (
        "The signer is a contract asked through ERC-1271, so this code need not change: "
        "the signer contract can verify another scheme."
    ),
    SignerSupport.KEY_ONLY: (
        "Only a key holder can be the signer here. This code has to change, and the "
        "signers have to move to accounts it can then accept."
    ),
    SignerSupport.CALLEE_DECIDES: (
        "The signature is passed to another contract as v, r, s. This code and the "
        "interface the two contracts share both have to change."
    ),
    SignerSupport.CONTRACT_FIXED_LENGTH: (
        "A contract signer is asked, but it is handed a signature of fixed length, 64 or 65 "
        "bytes, which is too short for a post-quantum signature. This code has to change to "
        "pass on a signature of any length."
    ),
    SignerSupport.CALLERS_UNKNOWN: (
        "No function in this file reaches the line, so what its callers accept is in other files."
    ),
}
"""Why each settled difficulty follows, in a sentence a reader can be shown."""

SETTLED_WITHOUT_SIGNER: dict[PrimitiveType, MigrationDifficulty] = {
    PrimitiveType.P256: MigrationDifficulty.MEDIUM,
    PrimitiveType.RSA: MigrationDifficulty.MEDIUM,
    PrimitiveType.BN254_PRECOMPILE: MigrationDifficulty.HIGH,
    PrimitiveType.BLS12_PRECOMPILE: MigrationDifficulty.HIGH,
    PrimitiveType.ECRECOVER: MigrationDifficulty.HIGH,
    PrimitiveType.MODEXP_PRECOMPILE: MigrationDifficulty.UNKNOWN,
}
"""The migration difficulty that follows from the kind of line, where no signer is checked.

It is used only for a line the scanner answers ``NOT_APPLICABLE`` for: one that works on
a key, a proof or a number passed to it and recovers or asks no account. ``ECRECOVER``
is here for the one such use the scanner knows, a call with a zero hash that multiplies
a point. A kind that is not listed settles nothing.
"""

SETTLED_WITHOUT_SIGNER_REASONS: dict[PrimitiveType, str] = {
    PrimitiveType.P256: (
        "This line is P-256 signature verification or key recovery on values passed to it. "
        "P-256 is an elliptic curve, so a check built on it cannot be kept: the contract that "
        "relies on it has to check another scheme, and its key holders need new keys. No "
        "account's signature is traced to this line, so no account has to move."
    ),
    PrimitiveType.RSA: (
        "This line is RSA signature verification on values passed to it. The check cannot be "
        "kept: it has to be replaced by a check of another scheme, and the signers need new "
        "keys. No account's signature is traced to this line, so no account has to move."
    ),
    PrimitiveType.BN254_PRECOMPILE: (
        "This line is an operation on the BN254 curve, which pairing-based proof verifiers "
        "are built on. Such a verifier cannot be kept: it has to be replaced by a verifier "
        "for another proof system, and the prover outside this code changes with it."
    ),
    PrimitiveType.BLS12_PRECOMPILE: (
        "This line is an operation on the BLS12-381 curve, which BLS signatures and "
        "pairing-based proofs are built on. Code built on it cannot be kept as it is, and "
        "something outside it changes too: a proof system and its prover, or the signers' "
        "keys."
    ),
    PrimitiveType.ECRECOVER: (
        "This line uses ecrecover to multiply a secp256k1 point, as one step of a larger "
        "check. That check has to be replaced as a whole, together with the code off-chain "
        "that produces what it checks."
    ),
    PrimitiveType.MODEXP_PRECOMPILE: (
        "This line is modular exponentiation, which a quantum computer does not break. Plain "
        "arithmetic needs no change, and an RSA check built on it has to be replaced."
    ),
}
"""Why each difficulty settled by the kind of line follows, in sentences a reader can be shown."""


def settles_without_signer(signer_support: SignerSupport, primitive: PrimitiveType | None) -> bool:
    """Whether the kind of line settles a difficulty the signer answer does not."""
    return (
        signer_support is SignerSupport.NOT_APPLICABLE
        and primitive is not None
        and primitive in SETTLED_WITHOUT_SIGNER
    )


def settled_difficulty(
    signer_support: SignerSupport, primitive: PrimitiveType | None = None
) -> MigrationDifficulty | None:
    """Return the difficulty the scanner settles for a line, or ``None`` for none.

    The signer answer settles it where it can (``SETTLED_DIFFICULTY``). Where that answer
    is ``NOT_APPLICABLE`` and ``primitive`` is given, the kind of line does
    (``SETTLED_WITHOUT_SIGNER``). With no ``primitive`` only the signer answer is used,
    which is how the difficulty was settled before the second rule existed.

    The settled value is only as good as ``signer_support``. That answer is worked out
    from one file, so a route in another file is not seen, and it does not say that a
    contract account can use the deployed system. The rule by kind says what the kind of
    line allows and not what this contract does with it. No model call takes part.
    """
    if primitive is not None and settles_without_signer(signer_support, primitive):
        return SETTLED_WITHOUT_SIGNER[primitive]
    return SETTLED_DIFFICULTY.get(signer_support)


def settled_reason(signer_support: SignerSupport, primitive: PrimitiveType | None = None) -> str:
    """Return why the settled difficulty follows, or "" where the scanner settles none."""
    if primitive is not None and settles_without_signer(signer_support, primitive):
        return SETTLED_WITHOUT_SIGNER_REASONS[primitive]
    return SETTLED_DIFFICULTY_REASONS.get(signer_support, "")


def settled_reasons() -> dict[str, MigrationDifficulty]:
    """Return every reason the scanner gives for a settled difficulty, with its value."""
    by_signer = {
        reason: SETTLED_DIFFICULTY[support]
        for support, reason in SETTLED_DIFFICULTY_REASONS.items()
    }
    by_kind = {
        reason: SETTLED_WITHOUT_SIGNER[primitive]
        for primitive, reason in SETTLED_WITHOUT_SIGNER_REASONS.items()
    }
    return {**by_signer, **by_kind}


class SignerFields(TypedDict):
    """The scanner's signer fields of a finding, as keyword arguments for a model."""

    signer_support: SignerSupport
    signer_note: str
    signer_order: SignerOrder
    expected_signer: ExpectedSigner
    signature_form: SignatureForm
    key_check_note: str
    key_check_call: str


def signer_fields(sink: Mapping[str, object]) -> SignerFields:
    """The signer fields of a scanner finding, for a model.

    A finding without ``signer_support`` and ``signer_note``, as from an older
    scanner, is not assessed. One without ``signer_order`` has no order read, and
    one without the key check fields has neither of them read, no note and no call.

    Raises:
        ValueError: ``signer_support`` is not a value of ``SignerSupport``,
            ``signer_order`` is not a value of ``SignerOrder``, ``expected_signer``
            is not a value of ``ExpectedSigner``, or ``signature_form`` is not a
            value of ``SignatureForm``.
    """
    support = sink.get("signer_support", SignerSupport.NOT_ASSESSED.value)
    order = sink.get("signer_order", SignerOrder.NOT_READ.value)
    expected = sink.get("expected_signer", ExpectedSigner.NOT_READ.value)
    form = sink.get("signature_form", SignatureForm.NOT_READ.value)
    return {
        "signer_support": SignerSupport(str(support)),
        "signer_note": str(sink.get("signer_note", "")),
        "signer_order": SignerOrder(str(order)),
        "expected_signer": ExpectedSigner(str(expected)),
        "signature_form": SignatureForm(str(form)),
        "key_check_note": str(sink.get("key_check_note", "")),
        "key_check_call": str(sink.get("key_check_call", "")),
    }


class CryptographicFinding(StrictAuditModel):
    """One audited cryptographic sink with classification metadata."""

    file_path: str = Field(..., min_length=1)
    line_number: int = Field(
        ...,
        description="1-based source line number consistent with scanner citations.",
    )
    primitive_type: PrimitiveType
    usage_category: UsageCategory
    migration_difficulty: MigrationDifficulty
    matched_pattern: str = Field(..., min_length=1)
    sink_line: str = Field(..., min_length=1)
    context_window: str = Field(..., min_length=1)
    rationale: str = ""
    migration_guidance: str = ""
    reference_note_ids: list[str] = Field(default_factory=list)
    notes_attached: bool = False
    similar_finding_ids: list[str] = Field(default_factory=list)
    signer_support: SignerSupport = SignerSupport.NOT_ASSESSED
    signer_note: str = Field(default="", max_length=MAX_SIGNER_NOTE_CHARS)
    signer_order: SignerOrder = SignerOrder.NOT_READ
    expected_signer: ExpectedSigner = ExpectedSigner.NOT_READ
    signature_form: SignatureForm = SignatureForm.NOT_READ
    key_check_note: str = Field(default="", max_length=MAX_KEY_CHECK_NOTE_CHARS)
    key_check_call: str = Field(default="", max_length=MAX_KEY_CHECK_CALL_CHARS)

    @field_validator("line_number")
    @classmethod
    def validate_line_number(cls, value: int) -> int:
        """Reject non-positive line numbers so citations stay file-aligned."""
        if value < 1:
            raise ValueError("line_number must be a positive 1-based integer")
        return value


class AuditReport(StrictAuditModel):
    """Structured audit output for one or more Solidity sources."""

    findings: list[CryptographicFinding] = Field(default_factory=list)
    summary: str = ""

    @property
    def finding_count(self) -> int:
        """Return the number of cryptographic findings in the report."""
        return len(self.findings)
