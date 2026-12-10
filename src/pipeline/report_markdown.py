"""Render ``AuditReport`` objects as human-readable Markdown."""

from __future__ import annotations

from collections import Counter

from schemas.audit_schema import AuditReport, CryptographicFinding


def _escape_pipe(text: str) -> str:
    """Escape pipe characters so table cells stay intact."""
    return text.replace("|", "\\|")


def _finding_heading(index: int, finding: CryptographicFinding) -> str:
    location = f"{finding.file_path}:{finding.line_number}"
    return f"### {index}. `{finding.primitive_type.value}` @ `{location}`"


def _render_finding(index: int, finding: CryptographicFinding) -> str:
    lines = [
        _finding_heading(index, finding),
        "",
        f"- **Matched pattern:** `{finding.matched_pattern}`",
        f"- **Usage category:** `{finding.usage_category.value}`",
        f"- **Migration difficulty:** `{finding.migration_difficulty.value}`",
        f"- **Sink line:** `{_escape_pipe(finding.sink_line.strip())}`",
    ]
    if finding.rationale:
        lines.append(f"- **Rationale:** {finding.rationale}")
    if finding.migration_guidance:
        lines.append(f"- **Migration guidance:** {finding.migration_guidance}")
    lines.append("")
    return "\n".join(lines)


def render_markdown_report(report: AuditReport) -> str:
    """Convert an audit report into Markdown with summary counts and findings."""
    primitive_counts = Counter(finding.primitive_type.value for finding in report.findings)
    summary = report.summary.strip() or "(no summary)"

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
