#!/usr/bin/env python3
"""Run golden-dataset benchmarks for scanner recall/precision-style metrics."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.metrics import (  # noqa: E402
    EvalMetrics,
    aggregate_metrics,
    format_percent,
    score_file_findings,
)
from llm.classifier import map_matched_pattern_to_primitive  # noqa: E402
from scanner.sink_scanner import scan_solidity_file  # noqa: E402
from schemas.audit_schema import (  # noqa: E402
    CryptographicFinding,
    MigrationDifficulty,
    UsageCategory,
)

DEFAULT_DATASET = ROOT / "evals" / "golden_dataset"
DEFAULT_EXPECTED = DEFAULT_DATASET / "expected_sinks.json"
DEFAULT_README = ROOT / "README.md"


def _finding_from_sink(sink: dict[str, str | int]) -> CryptographicFinding:
    """Lift a scanner sink dict into a CryptographicFinding for citation checks."""
    matched = str(sink["matched_pattern"])
    return CryptographicFinding(
        file_path=str(sink["file_path"]),
        line_number=int(sink["line_number"]),
        primitive_type=map_matched_pattern_to_primitive(matched),
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern=matched,
        sink_line=str(sink["sink_line"]),
        context_window=str(sink["context_window"]),
    )


def run_golden_eval(
    dataset_dir: Path = DEFAULT_DATASET,
    expected_path: Path = DEFAULT_EXPECTED,
) -> EvalMetrics:
    """Scan golden contracts and compute aggregate metrics."""
    expectations = json.loads(expected_path.read_text(encoding="utf-8"))
    results = []
    for file_name, expectation in sorted(expectations.items()):
        sol_path = dataset_dir / file_name
        if not sol_path.is_file():
            raise FileNotFoundError(f"missing golden contract: {sol_path}")
        source = sol_path.read_text(encoding="utf-8")
        sinks = scan_solidity_file(str(sol_path))
        findings = [_finding_from_sink(sink) for sink in sinks]
        patterns = [str(sink["matched_pattern"]) for sink in sinks]
        results.append(
            score_file_findings(
                file_name=file_name,
                expectation=expectation,
                matched_patterns=patterns,
                findings=findings,
                source=source,
            )
        )
    return aggregate_metrics(results)


def update_readme_metrics(metrics: EvalMetrics, readme_path: Path = DEFAULT_README) -> None:
    """Replace the Evaluation Benchmarks current-value cells with measured rates."""
    text = readme_path.read_text(encoding="utf-8")
    replacements = {
        r"(\| Deterministic sink recall \| 100% \| )[^|]+(\|)": (
            rf"\g<1>{format_percent(metrics.deterministic_sink_recall)} \2"
        ),
        r"(\| Control contract false positives \| 0% \| )[^|]+(\|)": (
            rf"\g<1>{format_percent(metrics.control_false_positive_rate)} \2"
        ),
        r"(\| Citation line-number accuracy \| 100% \| )[^|]+(\|)": (
            rf"\g<1>{format_percent(metrics.citation_line_number_accuracy)} \2"
        ),
    }
    updated = text
    for pattern, repl in replacements.items():
        updated, count = re.subn(pattern, repl, updated)
        if count != 1:
            raise RuntimeError(f"failed to update README metric for pattern {pattern!r}")
    readme_path.write_text(updated, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET,
        help="Directory containing golden .sol fixtures",
    )
    parser.add_argument(
        "--expected",
        type=Path,
        default=DEFAULT_EXPECTED,
        help="JSON file describing expected sinks per fixture",
    )
    parser.add_argument(
        "--update-readme",
        action="store_true",
        help="Write measured metrics into README.md",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full metrics JSON",
    )
    args = parser.parse_args(argv)

    metrics = run_golden_eval(dataset_dir=args.dataset, expected_path=args.expected)
    print("Golden dataset metrics")
    print(f"  deterministic_sink_recall: {format_percent(metrics.deterministic_sink_recall)}")
    print(f"  control_false_positive_rate: {format_percent(metrics.control_false_positive_rate)}")
    print(
        f"  citation_line_number_accuracy: {format_percent(metrics.citation_line_number_accuracy)}"
    )
    for file_result in metrics.files:
        print(
            f"  - {file_result.file_name}: findings={file_result.finding_count} "
            f"tp={file_result.true_positive} fp={file_result.false_positive} "
            f"fn={file_result.false_negative}"
        )
    if args.json:
        print(json.dumps(metrics.as_dict(), indent=2))
    if args.update_readme:
        update_readme_metrics(metrics, DEFAULT_README)
        print(f"Updated {DEFAULT_README}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
