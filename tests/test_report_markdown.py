"""Unit tests for Markdown audit report rendering."""

from __future__ import annotations

from pipeline.report_markdown import render_markdown_report
from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)


def _finding(**overrides: object) -> CryptographicFinding:
    payload: dict[str, object] = {
        "file_path": "contracts/Auth.sol",
        "line_number": 10,
        "primitive_type": PrimitiveType.ECRECOVER,
        "usage_category": UsageCategory.AUTH_SIGNER_CHECK,
        "migration_difficulty": MigrationDifficulty.MEDIUM,
        "matched_pattern": "ecrecover",
        "sink_line": "return ecrecover(hash, v, r, s);",
        "context_window": "function verify() {\n    return ecrecover(hash, v, r, s);\n}\n",
        "rationale": "Signer recovery.",
        "migration_guidance": "Use a PQ verifier.",
    }
    payload.update(overrides)
    return CryptographicFinding.model_validate(payload)


def test_render_markdown_empty_report() -> None:
    md = render_markdown_report(AuditReport(findings=[], summary="clean"))
    assert md.startswith("# Solidity PQC Audit Report\n")
    assert "**Finding count:** 0" in md
    assert "_No cryptographic sinks found._" in md
    assert "Primitive counts" not in md


def test_render_markdown_includes_findings_and_counts() -> None:
    report = AuditReport(
        findings=[
            _finding(),
            _finding(
                file_path="contracts/Permit.sol",
                line_number=22,
                primitive_type=PrimitiveType.ECDSA,
                matched_pattern="ECDSA.",
                sink_line="ECDSA.recover(digest, signature);",
                rationale="",
                migration_guidance="",
            ),
        ],
        summary="batch audit",
    )
    md = render_markdown_report(report)
    assert "**Summary:** batch audit" in md
    assert "**Finding count:** 2" in md
    assert "| `ECRECOVER` | 1 |" in md
    assert "| `ECDSA` | 1 |" in md
    assert "`ECRECOVER` @ `contracts/Auth.sol:10`" in md
    assert "**Rationale:** Signer recovery." in md
    assert "**Migration guidance:** Use a PQ verifier." in md
    # Optional semantic fields omitted when empty.
    assert md.count("**Rationale:**") == 1
    assert md.endswith("\n")


def test_render_markdown_escapes_pipes_in_sink_line() -> None:
    finding = _finding(sink_line="return a | b | ecrecover(hash, v, r, s);")
    md = render_markdown_report(AuditReport(findings=[finding], summary="x"))
    assert "a \\| b \\| ecrecover" in md
