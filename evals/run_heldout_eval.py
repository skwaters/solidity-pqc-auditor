#!/usr/bin/env python3
"""Run a per-sink benchmark split and print its recall and precision.

The default split is the held-out set. ``--split untouched`` runs the files that
were chosen and labelled before the scanner was first run on them.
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

from evals.heldout import (  # noqa: E402
    HELDOUT_SPLIT,
    SPLITS,
    BenchmarkSplit,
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


def format_summary(metrics: HeldoutMetrics, split: BenchmarkSplit = HELDOUT_SPLIT) -> str:
    """Build the plain-text report: aggregate counts, then one line per source."""
    lines = [
        split.title,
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


def update_readme(
    metrics: HeldoutMetrics,
    readme_path: Path = DEFAULT_README,
    split: BenchmarkSplit = HELDOUT_SPLIT,
) -> None:
    """Write the measured numbers of ``split`` into its README block."""
    text = readme_path.read_text(encoding="utf-8")
    readme_path.write_text(
        replace_readme_block(text, render_readme_block(metrics, split), split),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--split",
        choices=sorted(SPLITS),
        default=HELDOUT_SPLIT.name,
        help="Which set of labelled sources to run (default: heldout)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Manifest with pinned sources and labelled sinks (default: the split's own)",
    )
    parser.add_argument("--json", action="store_true", help="Print full metrics JSON")
    parser.add_argument(
        "--update-readme",
        action="store_true",
        help="Write measured metrics into README.md",
    )
    args = parser.parse_args(argv)

    split = SPLITS[args.split]
    metrics = run_heldout_eval(args.manifest if args.manifest is not None else split.manifest)
    print(format_summary(metrics, split))
    if args.json:
        print(metrics_json(metrics))
    if args.update_readme:
        update_readme(metrics, DEFAULT_README, split)
        print(f"Updated {DEFAULT_README}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
