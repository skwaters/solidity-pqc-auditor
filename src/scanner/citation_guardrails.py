"""Deterministic citation checks for audit findings.

Validates that line numbers and sink snippets match Solidity source verbatim.
This module must stay free of LLM SDK imports.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from schemas.audit_schema import CryptographicFinding


class CitationGuardrailError(Exception):
    """Raised when a finding's citations do not match source after retries."""


@dataclass(frozen=True)
class CitationValidationResult:
    """Outcome of checking one finding against source text."""

    is_valid: bool
    errors: tuple[str, ...] = ()

    @classmethod
    def ok(cls) -> CitationValidationResult:
        return cls(is_valid=True, errors=())

    @classmethod
    def failed(cls, *errors: str) -> CitationValidationResult:
        return cls(is_valid=False, errors=tuple(errors))


def load_source_text(file_path: str) -> str:
    """Read Solidity source from disk as UTF-8 text."""
    return Path(file_path).read_text(encoding="utf-8")


def validate_finding_against_source(
    finding: CryptographicFinding,
    source: str,
) -> CitationValidationResult:
    """Verify ``line_number`` / ``sink_line`` / context against ``source`` verbatim."""
    errors: list[str] = []
    lines = source.splitlines()

    if finding.line_number < 1 or finding.line_number > len(lines):
        return CitationValidationResult.failed(
            f"line_number {finding.line_number} out of range for file with {len(lines)} lines"
        )

    source_line = lines[finding.line_number - 1]
    if finding.sink_line != source_line:
        errors.append(
            "sink_line does not match source line "
            f"{finding.line_number} verbatim: "
            f"expected {source_line!r}, got {finding.sink_line!r}"
        )

    if finding.sink_line not in finding.context_window:
        errors.append("sink_line is not present verbatim inside context_window")

    if not _window_lines_match_source(finding.context_window, lines, finding.line_number):
        errors.append("context_window does not match contiguous source lines around the citation")

    if errors:
        return CitationValidationResult.failed(*errors)
    return CitationValidationResult.ok()


def _window_lines_match_source(
    context_window: str,
    source_lines: list[str],
    line_number: int,
) -> bool:
    window_lines = context_window.splitlines()
    if not window_lines:
        return False
    cited = source_lines[line_number - 1]
    max_start = len(source_lines) - len(window_lines)
    if max_start < 0:
        return False
    for start in range(0, max_start + 1):
        chunk = source_lines[start : start + len(window_lines)]
        if chunk == window_lines and cited in chunk:
            return True
    return False


def retry_until_citations_valid(
    produce_finding: Callable[[int, str | None], CryptographicFinding],
    source: str,
    *,
    max_attempts: int = 3,
) -> CryptographicFinding:
    """Call ``produce_finding`` until citations validate or attempts are exhausted.

    ``produce_finding(attempt_index, previous_error)`` should return a candidate finding.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")

    previous_error: str | None = None
    last_result: CitationValidationResult | None = None
    for attempt in range(max_attempts):
        finding = produce_finding(attempt, previous_error)
        last_result = validate_finding_against_source(finding, source)
        if last_result.is_valid:
            return finding
        previous_error = "; ".join(last_result.errors)

    detail = "; ".join(last_result.errors) if last_result else "unknown citation failure"
    raise CitationGuardrailError(
        f"citation guardrails failed after {max_attempts} attempts: {detail}"
    )
