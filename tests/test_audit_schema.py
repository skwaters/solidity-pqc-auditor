"""Unit tests for strict Pydantic audit schemas and domain enums."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)


def _valid_finding(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file_path": "contracts/Auth.sol",
        "line_number": 42,
        "primitive_type": PrimitiveType.ECRECOVER,
        "usage_category": UsageCategory.AUTH_SIGNER_CHECK,
        "migration_difficulty": MigrationDifficulty.MEDIUM,
        "matched_pattern": "ecrecover",
        "sink_line": "return ecrecover(hash, v, r, s);",
        "context_window": "function verify() {\n    return ecrecover(hash, v, r, s);\n}\n",
        "rationale": "Recovers an EOA signer for authentication.",
        "migration_guidance": "Migrate to a PQ-safe account-abstraction verifier.",
    }
    payload.update(overrides)
    return payload


def test_primitive_type_includes_required_members() -> None:
    assert PrimitiveType.ECRECOVER.value == "ECRECOVER"
    assert PrimitiveType.BN254_PRECOMPILE.value == "BN254_PRECOMPILE"
    assert {member.name for member in PrimitiveType} >= {
        "ECRECOVER",
        "BN254_PRECOMPILE",
        "ECDSA",
        "P256",
        "RSA",
    }


def test_usage_category_includes_required_members() -> None:
    assert UsageCategory.AUTH_SIGNER_CHECK.value == "AUTH_SIGNER_CHECK"
    assert UsageCategory.ZK_PROOF_VERIFICATION.value == "ZK_PROOF_VERIFICATION"


def test_migration_difficulty_enum_membership() -> None:
    assert {member.value for member in MigrationDifficulty} == {
        "LOW",
        "MEDIUM",
        "HIGH",
        "UNKNOWN",
    }


def test_cryptographic_finding_constructs_from_valid_payload() -> None:
    finding = CryptographicFinding.model_validate(_valid_finding())

    assert finding.line_number == 42
    assert finding.primitive_type is PrimitiveType.ECRECOVER
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert finding.migration_difficulty is MigrationDifficulty.MEDIUM


def test_cryptographic_finding_accepts_enum_string_values() -> None:
    finding = CryptographicFinding.model_validate(
        _valid_finding(
            primitive_type="BN254_PRECOMPILE",
            usage_category="ZK_PROOF_VERIFICATION",
            migration_difficulty="HIGH",
        )
    )

    assert finding.primitive_type is PrimitiveType.BN254_PRECOMPILE
    assert finding.usage_category is UsageCategory.ZK_PROOF_VERIFICATION
    assert finding.migration_difficulty is MigrationDifficulty.HIGH


def test_line_number_zero_raises_validation_error() -> None:
    with pytest.raises(ValidationError) as exc_info:
        CryptographicFinding.model_validate(_valid_finding(line_number=0))

    assert "line_number" in str(exc_info.value)


def test_line_number_negative_raises_validation_error() -> None:
    with pytest.raises(ValidationError) as exc_info:
        CryptographicFinding.model_validate(_valid_finding(line_number=-3))

    assert "line_number" in str(exc_info.value)


def test_unknown_enum_value_raises_validation_error() -> None:
    with pytest.raises(ValidationError):
        CryptographicFinding.model_validate(
            _valid_finding(primitive_type="NOT_A_REAL_PRIMITIVE")
        )


def test_missing_required_field_raises_validation_error() -> None:
    payload = _valid_finding()
    del payload["sink_line"]

    with pytest.raises(ValidationError) as exc_info:
        CryptographicFinding.model_validate(payload)

    assert "sink_line" in str(exc_info.value)


def test_audit_report_aggregates_findings() -> None:
    report = AuditReport(
        findings=[
            CryptographicFinding.model_validate(_valid_finding()),
            CryptographicFinding.model_validate(
                _valid_finding(
                    line_number=99,
                    primitive_type=PrimitiveType.BN254_PRECOMPILE,
                    usage_category=UsageCategory.ZK_PROOF_VERIFICATION,
                    matched_pattern="0x08",
                    sink_line="success := staticcall(gas(), 0x08, 0x00, 0xc0, 0x00, 0x20)",
                )
            ),
        ],
        summary="Two quantum-vulnerable sinks detected.",
    )

    assert report.finding_count == 2
    assert report.findings[1].primitive_type is PrimitiveType.BN254_PRECOMPILE


def test_audit_report_rejects_invalid_nested_finding() -> None:
    with pytest.raises(ValidationError):
        AuditReport.model_validate(
            {
                "findings": [_valid_finding(line_number=0)],
                "summary": "should fail",
            }
        )


def test_schemas_module_has_no_llm_imports() -> None:
    import schemas.audit_schema as audit_schema

    source_path = audit_schema.__file__
    assert source_path is not None
    source = open(source_path, encoding="utf-8").read()
    forbidden = ("openai", "anthropic", "litellm", "langchain", "groq")
    for package in forbidden:
        assert f"import {package}" not in source
        assert f"from {package}" not in source
