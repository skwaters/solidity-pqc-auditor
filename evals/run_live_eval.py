#!/usr/bin/env python3
"""Run the optional classification evaluation harness."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.live_eval import (  # noqa: E402
    LiveEvalError,
    estimate_live_eval_cost,
    run_live_eval,
    run_mocked_eval,
)
from llm.corpus_classifier import LocalPathError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--estimate",
        action="store_true",
        help="Print the budget estimate and exit without classifying",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Call a live model. Requires PQC_LIVE_LLM_EVAL=1 and LLM_API_KEY.",
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=None,
        help="Directory containing golden .sol fixtures",
    )
    args = parser.parse_args(argv)
    dataset = args.dataset
    estimate = estimate_live_eval_cost() if dataset is None else estimate_live_eval_cost(dataset)
    print("Live LLM evaluation budget")
    print(f"  sink_count: {estimate.sink_count}")
    print(f"  fast_calls: {estimate.fast_calls}")
    print(f"  reasoning_calls: {estimate.reasoning_calls}")
    print(f"  one_pass_usd: {estimate.one_pass_usd:.6f}")
    print(f"  retry_ceiling_calls: {estimate.retry_ceiling_calls}")
    print(f"  retry_ceiling_usd: {estimate.retry_ceiling_usd:.6f}")
    if args.estimate:
        return 0
    try:
        if args.live:
            result = run_live_eval() if dataset is None else run_live_eval(dataset_dir=dataset)
        else:
            result = run_mocked_eval() if dataset is None else run_mocked_eval(dataset)
    except (LiveEvalError, LocalPathError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result.as_dict(), indent=2))
    return 0 if result.failed_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
