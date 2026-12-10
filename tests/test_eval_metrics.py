"""Unit tests for golden-dataset scoring helpers and eval runner."""

from __future__ import annotations

import json
from pathlib import Path

from evals.metrics import aggregate_metrics, format_percent, score_file_findings
from evals.run_eval import run_golden_eval, update_readme_metrics

from schemas.audit_schema import (
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)


def _finding(
    *,
    line_number: int = 1,
    sink_line: str = "x",
    context: str = "x",
) -> CryptographicFinding:
    return CryptographicFinding(
        file_path="contracts/X.sol",
        line_number=line_number,
        primitive_type=PrimitiveType.ECRECOVER,
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern="ecrecover",
        sink_line=sink_line,
        context_window=context,
    )


def test_score_control_file_with_no_findings() -> None:
    result = score_file_findings(
        file_name="ERC20.sol",
        expectation={
            "control": True,
            "expect_min_findings": 0,
            "expect_max_findings": 0,
            "required_patterns_any": [],
        },
        matched_patterns=[],
        findings=[],
        source="pragma solidity ^0.8.0;\n",
    )
    assert result.false_positive is False
    assert result.finding_count == 0


def test_score_control_file_with_findings_is_false_positive() -> None:
    source = "return ecrecover(hash, v, r, s);"
    finding = _finding(line_number=1, sink_line=source, context=source)
    result = score_file_findings(
        file_name="ERC20.sol",
        expectation={
            "control": True,
            "expect_min_findings": 0,
            "expect_max_findings": 0,
            "required_patterns_any": [],
        },
        matched_patterns=["ecrecover"],
        findings=[finding],
        source=source,
    )
    assert result.false_positive is True


def test_aggregate_metrics_computes_rates() -> None:
    miss = score_file_findings(
        file_name="Safe.sol",
        expectation={
            "control": False,
            "expect_min_findings": 1,
            "required_patterns_any": ["ecrecover"],
            "exclude_from_recall": False,
        },
        matched_patterns=[],
        findings=[],
        source="x\n",
    )
    control = score_file_findings(
        file_name="ERC20.sol",
        expectation={
            "control": True,
            "expect_min_findings": 0,
            "expect_max_findings": 0,
            "required_patterns_any": [],
        },
        matched_patterns=[],
        findings=[],
        source="x\n",
    )
    source = "return ecrecover(hash, v, r, s);"
    tp = score_file_findings(
        file_name="ECDSA.sol",
        expectation={
            "control": False,
            "expect_min_findings": 1,
            "required_patterns_any": ["ecrecover"],
            "exclude_from_recall": False,
        },
        matched_patterns=["ecrecover"],
        findings=[_finding(line_number=1, sink_line=source, context=source)],
        source=source,
    )
    metrics = aggregate_metrics([tp, miss, control])
    assert metrics.deterministic_sink_recall == 0.5
    assert metrics.control_false_positive_rate == 0.0
    assert metrics.citation_line_number_accuracy == 1.0
    assert format_percent(0.5) == "50%"
    assert miss.false_negative is True


def test_run_golden_eval_on_real_dataset() -> None:
    metrics = run_golden_eval()
    assert metrics.deterministic_sink_recall == 1.0
    assert metrics.control_false_positive_rate == 0.0
    assert metrics.citation_line_number_accuracy == 1.0
    names = {f.file_name for f in metrics.files}
    assert names >= {"ECDSA.sol", "ERC20.sol", "Safe.sol", "P256.sol"}


def test_update_readme_metrics(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        "| Metric | Target | Current |\n"
        "| :--- | :--- | :--- |\n"
        "| Deterministic sink recall | 100% | In progress |\n"
        "| Control contract false positives | 0% | In progress |\n"
        "| Citation line-number accuracy | 100% | Planned |\n",
        encoding="utf-8",
    )
    metrics = run_golden_eval()
    update_readme_metrics(metrics, readme)
    text = readme.read_text(encoding="utf-8")
    assert "| Deterministic sink recall | 100% | 100% |" in text
    assert "| Control contract false positives | 0% | 0% |" in text
    assert "| Citation line-number accuracy | 100% | 100% |" in text


def test_expected_sinks_manifest_is_valid_json() -> None:
    path = Path(__file__).resolve().parents[1] / "evals/golden_dataset/expected_sinks.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "ERC20.sol" in data
    assert data["ERC20.sol"]["control"] is True
    assert data["ERC20Permit.sol"]["required_patterns_any"] == ["ECDSA."]
    assert data["CompatibilityFallbackHandler.sol"]["required_patterns_any"] == ["ecrecover"]
