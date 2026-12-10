"""Scoring helpers for golden-dataset evaluation (deterministic, no LLM)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from scanner.citation_guardrails import validate_finding_against_source
from schemas.audit_schema import CryptographicFinding


@dataclass(frozen=True)
class FileEvalResult:
    """Per-file scan/eval outcome."""

    file_name: str
    finding_count: int
    control: bool
    exclude_from_recall: bool
    true_positive: bool
    false_positive: bool
    false_negative: bool
    citation_valid_count: int
    citation_total: int


@dataclass(frozen=True)
class EvalMetrics:
    """Aggregate benchmark metrics for README / CI reporting."""

    deterministic_sink_recall: float
    control_false_positive_rate: float
    citation_line_number_accuracy: float
    files: tuple[FileEvalResult, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "deterministic_sink_recall": self.deterministic_sink_recall,
            "control_false_positive_rate": self.control_false_positive_rate,
            "citation_line_number_accuracy": self.citation_line_number_accuracy,
            "files": [file.__dict__ for file in self.files],
        }


def score_file_findings(
    *,
    file_name: str,
    expectation: dict[str, Any],
    matched_patterns: list[str],
    findings: list[CryptographicFinding],
    source: str,
) -> FileEvalResult:
    """Score one golden file against expectation metadata and citation checks."""
    control = bool(expectation.get("control", False))
    exclude_from_recall = bool(expectation.get("exclude_from_recall", False))
    min_findings = int(expectation.get("expect_min_findings", 0))
    max_findings = expectation.get("expect_max_findings")
    required_any = list(expectation.get("required_patterns_any", []))

    finding_count = len(findings)
    has_required = (
        True if not required_any else any(pattern in matched_patterns for pattern in required_any)
    )
    meets_min = finding_count >= min_findings
    meets_max = True if max_findings is None else finding_count <= int(max_findings)

    true_positive = (not control) and meets_min and has_required
    false_negative = (not control) and (not exclude_from_recall) and not true_positive
    false_positive = control and finding_count > 0
    if not control and max_findings is not None and not meets_max:
        false_positive = True

    citation_valid = 0
    for finding in findings:
        if validate_finding_against_source(finding, source).is_valid:
            citation_valid += 1

    return FileEvalResult(
        file_name=file_name,
        finding_count=finding_count,
        control=control,
        exclude_from_recall=exclude_from_recall,
        true_positive=true_positive,
        false_positive=false_positive,
        false_negative=false_negative,
        citation_valid_count=citation_valid,
        citation_total=finding_count,
    )


def aggregate_metrics(file_results: list[FileEvalResult]) -> EvalMetrics:
    """Aggregate per-file results into README-facing rates."""
    recall_files = [f for f in file_results if not f.control and not f.exclude_from_recall]
    tp = sum(1 for f in recall_files if f.true_positive)
    fn = sum(1 for f in recall_files if f.false_negative)
    recall = 1.0 if (tp + fn) == 0 else tp / (tp + fn)

    control_files = [f for f in file_results if f.control]
    control_fp = sum(1 for f in control_files if f.false_positive)
    control_fp_rate = 0.0 if not control_files else control_fp / len(control_files)

    citation_valid = sum(f.citation_valid_count for f in file_results)
    citation_total = sum(f.citation_total for f in file_results)
    citation_accuracy = 1.0 if citation_total == 0 else citation_valid / citation_total

    return EvalMetrics(
        deterministic_sink_recall=recall,
        control_false_positive_rate=control_fp_rate,
        citation_line_number_accuracy=citation_accuracy,
        files=tuple(file_results),
    )


def format_percent(rate: float) -> str:
    """Format a 0..1 rate as a percentage string for README tables."""
    return f"{rate * 100:.0f}%"
