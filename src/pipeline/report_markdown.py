"""Render ``AuditReport`` objects as human-readable Markdown."""

from __future__ import annotations

import unicodedata
from collections import Counter

from schemas.audit_schema import AuditReport, CryptographicFinding, SignerSupport

REPLACEMENT = "\ufffd"

SIGNER_SUPPORT_TEXT: dict[SignerSupport, str] = {
    SignerSupport.KEY_ONLY: "a key holder only",
    SignerSupport.CONTRACT_ONLY: "a contract signer only",
    SignerSupport.KEY_OR_CONTRACT: "a key holder or a contract signer",
    SignerSupport.CONTRACT_FIXED_LENGTH: "a contract signer, handed a signature of 64 or 65 bytes",
    SignerSupport.CALLERS_UNKNOWN: "depends on callers that were not scanned",
    SignerSupport.NOT_REACHED: "not reached by the deployed contract's functions",
    SignerSupport.CALLEE_DECIDES: "decided by the called contract",
    SignerSupport.NOT_APPLICABLE: "not a check of an account's signature",
    SignerSupport.NOT_ASSESSED: "not assessed",
}
"""How each signer answer reads in a report."""


def visible_text(text: str) -> str:
    """Show control and formatting characters as a placeholder.

    A report may quote source that a stranger wrote. An escape sequence in it could
    rewrite the terminal the report is printed to, and a direction override could
    make a line read differently from what it says. Tabs and line ends are kept.
    """
    return "".join(
        REPLACEMENT
        if unicodedata.category(character).startswith("C") and character not in "\t\n"
        else character
        for character in text
    )


def _escape_pipe(text: str) -> str:
    """Escape pipe characters so table cells stay intact."""
    return text.replace("|", "\\|")


def _finding_heading(index: int, finding: CryptographicFinding) -> str:
    location = f"{visible_text(finding.file_path)}:{finding.line_number}"
    return f"### {index}. `{finding.primitive_type.value}` @ `{location}`"


def _signer_line(finding: CryptographicFinding) -> str:
    text = SIGNER_SUPPORT_TEXT[finding.signer_support]
    note = visible_text(finding.signer_note).strip()
    return f"- **Accepted signer:** {text}." + (f" {note}" if note else "")


def _render_finding(index: int, finding: CryptographicFinding) -> str:
    lines = [
        _finding_heading(index, finding),
        "",
        f"- **Matched pattern:** `{visible_text(finding.matched_pattern)}`",
        f"- **Usage category:** `{finding.usage_category.value}`",
        f"- **Migration difficulty:** `{finding.migration_difficulty.value}`",
        f"- **Sink line:** `{_escape_pipe(visible_text(finding.sink_line).strip())}`",
    ]
    if finding.signer_support is not SignerSupport.NOT_ASSESSED or finding.signer_note:
        lines.append(_signer_line(finding))
    if finding.rationale:
        lines.append(f"- **Rationale:** {visible_text(finding.rationale)}")
    if finding.migration_guidance:
        lines.append(f"- **Migration guidance:** {visible_text(finding.migration_guidance)}")
    lines.append("")
    return "\n".join(lines)


def render_markdown_report(report: AuditReport) -> str:
    """Convert an audit report into Markdown with summary counts and findings."""
    primitive_counts = Counter(finding.primitive_type.value for finding in report.findings)
    summary = visible_text(report.summary).strip() or "(no summary)"

    parts: list[str] = [
        "# Solidity PQC Audit Report",
        "",
        f"**Summary:** {summary}",
        "",
        f"**Finding count:** {report.finding_count}",
        "",
    ]

    if primitive_counts:
        parts.append("## Primitive counts")
        parts.append("")
        parts.append("| Primitive | Count |")
        parts.append("| --- | ---: |")
        for name, count in sorted(primitive_counts.items()):
            parts.append(f"| `{name}` | {count} |")
        parts.append("")

    parts.append("## Findings")
    parts.append("")
    if not report.findings:
        parts.append("_No cryptographic sinks found._")
        parts.append("")
    else:
        for index, finding in enumerate(report.findings, start=1):
            parts.append(_render_finding(index, finding))

    return "\n".join(parts).rstrip() + "\n"
