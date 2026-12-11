#!/usr/bin/env python3
"""Run the held-out benchmark and print per-sink recall and precision."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.heldout import (  # noqa: E402
    DEFAULT_MANIFEST,
    HeldoutMetrics,
    SinkKey,
    format_rate,
    metrics_json,
    render_readme_block,
    replace_readme_block,
    run_heldout_eval,
)

DEFAULT_README = ROOT / "README.md"


def _format_keys(keys: tuple[SinkKey, ...]) -> str:
    return ", ".join(f"{line}:{kind}" for line, kind in keys)


def format_summary(metrics: HeldoutMetrics) -> str:
    """Build the plain-text report: aggregate counts, then one line per source."""
    lines = [
        "Held-out benchmark (per sink)",
        f"  recall: {format_rate(metrics.recall)} "
        f"({metrics.true_positives} of {metrics.labelled} labelled sinks reported)",
        f"  precision: {format_rate(metrics.precision)} "
        f"({metrics.true_positives} of {metrics.reported} findings match a label)",
    ]
    for score in metrics.by_kind():
        lines.append(f"  kind {score.kind}: {score.detected} of {score.labelled}")
    for source in metrics.sources:
        lines.append(
            f"  - {source.source_id} [{source.role}]: tp={source.true_positives} "
            f"fp={source.false_positives} fn={source.false_negatives}"
        )
        if source.missed:
            lines.append(f"      missed: {_format_keys(source.missed)}")
        if source.unexpected:
            lines.append(f"      unexpected: {_format_keys(source.unexpected)}")
    return "\n".join(lines)


def update_readme(metrics: HeldoutMetrics, readme_path: Path = DEFAULT_README) -> None:
    """Write the measured held-out numbers into the README block."""
    text = readme_path.read_text(encoding="utf-8")
    readme_path.write_text(
        replace_readme_block(text, render_readme_block(metrics)),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Held-out manifest with pinned sources and labelled sinks",
    )
    parser.add_argument("--json", action="store_true", help="Print full metrics JSON")
    parser.add_argument(
        "--update-readme",
        action="store_true",
        help="Write measured metrics into README.md",
    )
    args = parser.parse_args(argv)

    metrics = run_heldout_eval(args.manifest)
    print(format_summary(metrics))
    if args.json:
        print(metrics_json(metrics))
    if args.update_readme:
        update_readme(metrics)
        print(f"Updated {DEFAULT_README}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
