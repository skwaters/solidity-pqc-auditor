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
    """Estimated effort to migrate the sink off quantum-vulnerable primitives."""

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


class SignerFields(TypedDict):
    """The three signer fields of a finding, as keyword arguments for a model."""

    signer_support: SignerSupport
    signer_note: str
    signer_order: SignerOrder


def signer_fields(sink: Mapping[str, object]) -> SignerFields:
    """The signer fields of a scanner finding, for a model.

    A finding without ``signer_support`` and ``signer_note``, as from an older
    scanner, is not assessed. One without ``signer_order`` has no order read.

    Raises:
        ValueError: ``signer_support`` is not a value of ``SignerSupport``, or
            ``signer_order`` is not a value of ``SignerOrder``.
    """
    support = sink.get("signer_support", SignerSupport.NOT_ASSESSED.value)
    order = sink.get("signer_order", SignerOrder.NOT_READ.value)
    return {
        "signer_support": SignerSupport(str(support)),
        "signer_note": str(sink.get("signer_note", "")),
        "signer_order": SignerOrder(str(order)),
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
