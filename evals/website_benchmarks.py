#!/usr/bin/env python3
"""Write the benchmark figures the website homepage shows.

The homepage reads ``website/data/benchmarks.json`` instead of holding numbers in
its HTML. This module builds that file from the golden eval (scored per file), the
held-out benchmark (scored per sink) and the untouched split (scored per sink, on
files labelled before the scanner was first run on them). Everything here is
deterministic; there are no network or LLM calls.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pydantic import Field, ValidationError, model_validator  # noqa: E402

from evals.heldout import (  # noqa: E402
    LABEL_KINDS,
    UNTOUCHED_MANIFEST,
    HeldoutMetrics,
    SourceRole,
    format_rate,
    run_heldout_eval,
)
from evals.metrics import EvalMetrics  # noqa: E402
from evals.run_eval import run_golden_eval  # noqa: E402
from schemas.audit_schema import StrictAuditModel  # noqa: E402

DEFAULT_OUTPUT = ROOT / "website" / "data" / "benchmarks.json"


class WebsiteBenchmarksError(Exception):
    """Raised when the published benchmark file is missing or invalid."""


class CountedRate(StrictAuditModel):
    """A rate with the counts behind it, so the site never shows a bare percentage."""

    rate: str
    numerator: int = Field(..., ge=0)
    denominator: int = Field(..., ge=0)

    @model_validator(mode="after")
    def validate_rate_matches_counts(self) -> CountedRate:
        if self.numerator > self.denominator:
            raise ValueError("numerator must not exceed denominator")
        expected = display_rate(self.numerator, self.denominator)
        if self.rate != expected:
            raise ValueError(f"rate {self.rate!r} does not match counts; expected {expected!r}")
        return self


class GoldenBenchmark(StrictAuditModel):
    """Golden-fixture figures. Each one counts whole files, not individual sinks."""

    fixtures: list[str] = Field(..., min_length=1)
    control_fixtures: list[str] = Field(default_factory=list)
    file_recall: CountedRate
    control_false_positives: CountedRate
    citation_accuracy: CountedRate

    @model_validator(mode="after")
    def validate_fixture_names(self) -> GoldenBenchmark:
        if any(not name.strip() for name in self.fixtures):
            raise ValueError("fixture names must be non-empty")
        if len(set(self.fixtures)) != len(self.fixtures):
            raise ValueError("duplicate fixture name")
        unknown = sorted(set(self.control_fixtures) - set(self.fixtures))
        if unknown:
            raise ValueError(f"control fixtures are not in the fixture list: {unknown}")
        return self


class HeldoutBenchmark(StrictAuditModel):
    """Figures for one per-sink split. Each one counts individual hand-labelled sinks."""

    source_count: int = Field(..., ge=1)
    control_count: int = Field(..., ge=0)
    sink_recall: CountedRate
    sink_precision: CountedRate
    missed_by_kind: dict[str, int] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_counts(self) -> HeldoutBenchmark:
        if self.control_count > self.source_count:
            raise ValueError("control_count must not exceed source_count")
        for kind, count in self.missed_by_kind.items():
            if kind not in LABEL_KINDS:
                raise ValueError(f"unknown sink kind: {kind!r}")
            if count < 1:
                raise ValueError(f"missed count for {kind} must be at least 1")
        missed = self.sink_recall.denominator - self.sink_recall.numerator
        if sum(self.missed_by_kind.values()) != missed:
            raise ValueError("missed_by_kind must add up to the labelled sinks not reported")
        return self


class WebsiteBenchmarks(StrictAuditModel):
    """Everything the homepage metrics section shows."""

    golden: GoldenBenchmark
    heldout: HeldoutBenchmark
    untouched: HeldoutBenchmark


def display_rate(numerator: int, denominator: int) -> str:
    """Format a share as a whole percentage, or ``n/a`` when nothing was counted."""
    return format_rate(None if denominator == 0 else numerator / denominator)


def counted_rate(numerator: int, denominator: int) -> CountedRate:
    """Build a rate from its counts."""
    return CountedRate(
        rate=display_rate(numerator, denominator),
        numerator=numerator,
        denominator=denominator,
    )


def golden_benchmark(metrics: EvalMetrics) -> GoldenBenchmark:
    """Reduce golden eval results to per-file counts."""
    scored = [f for f in metrics.files if not f.control and not f.exclude_from_recall]
    detected = sum(1 for f in scored if f.true_positive)
    undetected = sum(1 for f in scored if f.false_negative)
    controls = [f for f in metrics.files if f.control]
    return GoldenBenchmark(
        fixtures=[f.file_name for f in metrics.files],
        control_fixtures=[f.file_name for f in controls],
        file_recall=counted_rate(detected, detected + undetected),
        control_false_positives=counted_rate(
            sum(1 for f in controls if f.false_positive), len(controls)
        ),
        citation_accuracy=counted_rate(
            sum(f.citation_valid_count for f in metrics.files),
            sum(f.citation_total for f in metrics.files),
        ),
    )


def heldout_benchmark(metrics: HeldoutMetrics) -> HeldoutBenchmark:
    """Reduce the results of one per-sink split to counts."""
    return HeldoutBenchmark(
        source_count=len(metrics.sources),
        control_count=sum(
            1 for source in metrics.sources if source.role == SourceRole.CONTROL.value
        ),
        sink_recall=counted_rate(metrics.true_positives, metrics.labelled),
        sink_precision=counted_rate(metrics.true_positives, metrics.reported),
        missed_by_kind={
            score.kind: score.labelled - score.detected
            for score in metrics.by_kind()
            if score.labelled > score.detected
        },
    )


def build_website_benchmarks(
    golden: EvalMetrics | None = None,
    heldout: HeldoutMetrics | None = None,
    untouched: HeldoutMetrics | None = None,
) -> WebsiteBenchmarks:
    """Build the published figures, running each eval that was not passed in."""
    return WebsiteBenchmarks(
        golden=golden_benchmark(golden if golden is not None else run_golden_eval()),
        heldout=heldout_benchmark(heldout if heldout is not None else run_heldout_eval()),
        untouched=heldout_benchmark(
            untouched if untouched is not None else run_heldout_eval(UNTOUCHED_MANIFEST)
        ),
    )


def render_website_benchmarks(benchmarks: WebsiteBenchmarks) -> str:
    """Serialize the figures exactly as they are committed."""
    return benchmarks.model_dump_json(indent=2) + "\n"


def write_website_benchmarks(benchmarks: WebsiteBenchmarks, path: Path = DEFAULT_OUTPUT) -> None:
    """Write the figures to the website data directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_website_benchmarks(benchmarks), encoding="utf-8")


def load_website_benchmarks(path: Path = DEFAULT_OUTPUT) -> WebsiteBenchmarks:
    """Load and validate the published figures."""
    if not path.is_file():
        raise WebsiteBenchmarksError(f"website benchmarks not found: {path}")
    try:
        return WebsiteBenchmarks.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise WebsiteBenchmarksError(f"invalid website benchmarks {path}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Where to write the benchmark figures",
    )
    args = parser.parse_args(argv)

    benchmarks = build_website_benchmarks()
    write_website_benchmarks(benchmarks, args.output)
    golden, heldout, untouched = benchmarks.golden, benchmarks.heldout, benchmarks.untouched
    print(f"Wrote {args.output}")
    print(
        f"  golden file recall: {golden.file_recall.rate} "
        f"({golden.file_recall.numerator} of {golden.file_recall.denominator} fixtures)"
    )
    print(
        f"  held-out sink recall: {heldout.sink_recall.rate} "
        f"({heldout.sink_recall.numerator} of {heldout.sink_recall.denominator} labelled sinks)"
    )
    print(
        f"  held-out sink precision: {heldout.sink_precision.rate} "
        f"({heldout.sink_precision.numerator} of {heldout.sink_precision.denominator} findings)"
    )
    print(
        f"  untouched sink recall: {untouched.sink_recall.rate} "
        f"({untouched.sink_recall.numerator} of {untouched.sink_recall.denominator} labelled sinks)"
    )
    print(
        f"  untouched sink precision: {untouched.sink_precision.rate} "
        f"({untouched.sink_precision.numerator} of "
        f"{untouched.sink_precision.denominator} findings)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
