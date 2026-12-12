"""CLI for single-file or directory Solidity cryptographic audits."""

from __future__ import annotations

import argparse
import json
import sys
from enum import StrEnum
from pathlib import Path

from deployed.audit import run_address_audit
from deployed.sourcify import DeployedSourceError, NotVerifiedError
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
            "*.sol files while skipping common dependency/build folders. With --address, "
            "the verified source of a deployed contract is fetched from Sourcify and "
            "scanned instead."
        ),
    )
    parser.add_argument(
        "path",
        type=Path,
        nargs="?",
        default=None,
        help="Path to a .sol file or a directory of contracts",
    )
    parser.add_argument(
        "--address",
        default=None,
        help=(
            "Scan the deployed contract at this address (0x and 40 hexadecimal "
            "characters) in place of a path. Its verified source is fetched from Sourcify."
        ),
    )
    parser.add_argument(
        "--chain-id",
        type=int,
        default=1,
        help="Chain the address is on, with --address (default: 1, Ethereum mainnet)",
    )
    parser.add_argument(
        "--no-implementations",
        action="store_true",
        help="With --address, do not also scan the implementations of a proxy",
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


def format_report(
    report: object, output_format: OutputFormat | str, *, ascii_only: bool = False
) -> str:
    """Serialize an ``AuditReport`` to JSON or Markdown.

    With ``ascii_only``, the JSON writes every character outside ASCII as an escape.
    The data is the same. It is used for source fetched from elsewhere, so that
    nothing in it can act on the terminal it is printed to.
    """
    from schemas.audit_schema import AuditReport

    if not isinstance(report, AuditReport):
        raise TypeError("format_report expects an AuditReport")
    resolved = OutputFormat(output_format)
    if resolved is OutputFormat.JSON:
        if ascii_only:
            return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=True)
        return report.model_dump_json(indent=2)
    return render_markdown_report(report)


EXIT_NOT_VERIFIED = 5
EXIT_SOURCE_UNAVAILABLE = 6


def _check_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """End with a usage error unless exactly one of a path and an address is given."""
    if (args.path is None) == (args.address is None):
        parser.error("give a path or --address, not both and not neither")
    if args.address is None:
        if args.chain_id != 1 or args.no_implementations:
            parser.error("--chain-id and --no-implementations need --address")
        return
    if args.mode != AuditMode.SCAN_ONLY.value:
        parser.error(
            "--address supports scan-only: full mode checks citations against files "
            "on disk, and fetched source is not written to disk"
        )
    if args.index is not None:
        parser.error("--index is used in full mode, which --address does not support")


def _run_address(args: argparse.Namespace) -> int:
    """Scan a deployed contract and emit the report. Returns the exit code."""
    try:
        report = run_address_audit(
            args.address,
            chain_id=args.chain_id,
            window_size=args.window_size,
            follow_implementations=not args.no_implementations,
        )
    except NotVerifiedError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_NOT_VERIFIED
    except DeployedSourceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_SOURCE_UNAVAILABLE
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    emit_text(format_report(report, args.format, ascii_only=True), args.out)
    return 0


def run_cli(argv: list[str] | None = None) -> int:
    """Parse argv, run the audit pipeline, and emit the report. Returns exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _check_arguments(parser, args)
    if args.address is not None:
        return _run_address(args)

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
