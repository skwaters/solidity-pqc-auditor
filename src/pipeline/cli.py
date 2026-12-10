"""CLI for single-file or directory Solidity cryptographic audits."""

from __future__ import annotations

import argparse
import sys
from enum import StrEnum
from pathlib import Path

from llm.classifier import ClassificationError
from pipeline.audit import AuditMode, PipelineError, run_path_audit
from pipeline.report_markdown import render_markdown_report
from scanner.citation_guardrails import CitationGuardrailError


class OutputFormat(StrEnum):
    """Supported report serialization formats."""

    JSON = "json"
    MARKDOWN = "markdown"


def build_parser() -> argparse.ArgumentParser:
    """Construct the ``pqc-audit`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="pqc-audit",
        description=(
            "Audit a Solidity file or directory for quantum-vulnerable cryptographic "
            "sinks. scan-only uses the deterministic scanner; full adds LLM "
            "classification with citation guardrails. Directories recursively discover "
            "*.sol files while skipping common dependency/build folders."
        ),
    )
    parser.add_argument(
        "path",
        type=Path,
        help="Path to a .sol file or a directory of contracts",
    )
    parser.add_argument(
        "--mode",
        choices=[AuditMode.SCAN_ONLY.value, AuditMode.FULL.value],
        default=AuditMode.SCAN_ONLY.value,
        help="Pipeline depth (default: scan-only)",
    )
    parser.add_argument(
        "--format",
        choices=[OutputFormat.JSON.value, OutputFormat.MARKDOWN.value],
        default=OutputFormat.JSON.value,
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write output (default: stdout)",
    )
    parser.add_argument(
        "--window-size",
        type=int,
        default=15,
        help="Scanner context window radius in lines (default: 15)",
    )
    parser.add_argument(
        "--index",
        type=Path,
        default=None,
        help="Optional stored findings index used as full-mode supporting context",
    )
    return parser


def emit_text(text: str, out_path: Path | None) -> None:
    """Write text to ``out_path`` or stdout, ensuring a trailing newline."""
    payload = text if text.endswith("\n") else text + "\n"
    if out_path is None:
        sys.stdout.write(payload)
        return
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(payload, encoding="utf-8")


def format_report(report: object, output_format: OutputFormat | str) -> str:
    """Serialize an ``AuditReport`` to JSON or Markdown."""
    from schemas.audit_schema import AuditReport

    if not isinstance(report, AuditReport):
        raise TypeError("format_report expects an AuditReport")
    resolved = OutputFormat(output_format)
    if resolved is OutputFormat.JSON:
        return report.model_dump_json(indent=2)
    return render_markdown_report(report)


def run_cli(argv: list[str] | None = None) -> int:
    """Parse argv, run the audit pipeline, and emit the report. Returns exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = run_path_audit(
            args.path,
            mode=args.mode,
            window_size=args.window_size,
            index_path=args.index,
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

    emit_text(format_report(report, args.format), args.out)
    return 0


def main(argv: list[str] | None = None) -> None:
    """Console-script entrypoint."""
    raise SystemExit(run_cli(argv))


if __name__ == "__main__":
    main()
