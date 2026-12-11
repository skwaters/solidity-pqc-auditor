"""Strict Pydantic contracts for cryptographic audit findings and reports.

These models are shared between the deterministic scanner outputs and the LLM
classifier. No LLM SDK imports belong in this module.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictAuditModel(BaseModel):
    """Base model that rejects unknown fields (important for LLM JSON)."""

    model_config = ConfigDict(extra="forbid")


class PrimitiveType(StrEnum):
    """Quantum-vulnerable cryptographic dependency detected in Solidity.

    Most members name a primitive the contract verifies itself. ``ERC1271`` and
    ``ERC2612_PERMIT`` are indirect: another contract verifies the signature.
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
