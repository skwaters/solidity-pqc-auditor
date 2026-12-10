"""Minimal CLI for single-file Solidity cryptographic audits."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from llm.classifier import ClassificationError
from pipeline.audit import AuditMode, PipelineError, run_audit
from scanner.citation_guardrails import CitationGuardrailError


def build_parser() -> argparse.ArgumentParser:
    """Construct the ``pqc-audit`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="pqc-audit",
        description=(
            "Audit a Solidity file for quantum-vulnerable cryptographic sinks. "
            "scan-only uses the deterministic scanner; full adds LLM classification "
            "with citation guardrails."
        ),
    )
    parser.add_argument(
        "path",
        type=Path,
        help="Path to a single .sol file",
    )
    parser.add_argument(
        "--mode",
        choices=[AuditMode.SCAN_ONLY.value, AuditMode.FULL.value],
        default=AuditMode.SCAN_ONLY.value,
        help="Pipeline depth (default: scan-only)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write JSON output (default: stdout)",
    )
    parser.add_argument(
        "--window-size",
        type=int,
        default=15,
        help="Scanner context window radius in lines (default: 15)",
    )
    return parser


def emit_json(text: str, out_path: Path | None) -> None:
    """Write JSON text to ``out_path`` or stdout."""
    if out_path is None:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")


def run_cli(argv: list[str] | None = None) -> int:
    """Parse argv, run the audit pipeline, and emit JSON. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = run_audit(
            args.path,
            mode=args.mode,
            window_size=args.window_size,
        )
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ClassificationError as exc:
        print(f"error: classification failed: {exc}", file=sys.stderr)
        return 3
    except CitationGuardrailError as exc:
        print(f"error: citation guardrails failed: {exc}", file=sys.stderr)
        return 4
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    emit_json(report.model_dump_json(indent=2), args.out)
    return 0


def main(argv: list[str] | None = None) -> None:
    """Console-script entrypoint."""
    raise SystemExit(run_cli(argv))


if __name__ == "__main__":
    main()
