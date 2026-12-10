"""End-to-end audit orchestration (scan → optional LLM classify → report)."""

from pipeline.audit import (
    AuditMode,
    PipelineError,
    run_audit,
    run_path_audit,
    run_source_audit,
)
from pipeline.discovery import DEFAULT_IGNORE_DIR_NAMES, discover_solidity_files
from pipeline.report_markdown import render_markdown_report

__all__ = [
    "AuditMode",
    "DEFAULT_IGNORE_DIR_NAMES",
    "PipelineError",
    "discover_solidity_files",
    "render_markdown_report",
    "run_audit",
    "run_path_audit",
    "run_source_audit",
]
