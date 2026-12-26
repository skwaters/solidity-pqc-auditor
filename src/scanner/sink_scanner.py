"""Deterministic scanner for quantum-vulnerable cryptographic sinks in Solidity."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from scanner.assembly_selector_calls import find_assembly_selector_calls
from scanner.imports import imported_constant_source
from scanner.indirect_calls import find_indirect_signature_calls, indirect_patterns
from scanner.lexer import (
    mask_string_literals,
    prepare_source_for_scan,
    strip_solidity_comments,
)
from scanner.library_calls import find_library_calls, library_patterns
from scanner.limits import ScanLimitError
from scanner.precompile_calls import find_precompile_calls, precompile_patterns
from scanner.signer_support import assess_signer_support

__all__ = [
    "mask_string_literals",
    "prepare_source_for_scan",
    "scan_solidity_file",
    "scan_solidity_source",
    "scanner_patterns",
    "strip_solidity_comments",
]

ECRECOVER_LABEL = "ecrecover"
VERIFY_NATIVE_LABEL = "verifyNative"
VERIFY_SOLIDITY_LABEL = "verifySolidity"
P256_VERIFY_LABEL = "P256.verify"
P256_RECOVERY_LABEL = "P256.recovery"

# Labels for P-256 verification functions that a file defines itself.
P256_IMPLEMENTATION_LABELS: tuple[str, ...] = (
    VERIFY_NATIVE_LABEL,
    VERIFY_SOLIDITY_LABEL,
    P256_VERIFY_LABEL,
    P256_RECOVERY_LABEL,
)

_ECRECOVER_PATTERN = re.compile(r"\becrecover\b")

_VERIFY_NATIVE_PATTERN = re.compile(r"\bverifyNative\b")
_VERIFY_SOLIDITY_PATTERN = re.compile(r"\bverifySolidity\b")
_P256_FUNCTION_VERIFY = re.compile(r"\bfunction\s+verify\s*\(")
_P256_FUNCTION_RECOVERY = re.compile(r"\bfunction\s+recovery\s*\(")
_P256_LIBRARY_PATTERN = re.compile(r"\blibrary\s+P256\b")


def scanner_patterns() -> tuple[str, ...]:
    """Every ``matched_pattern`` label a scan can report, each listed once.

    The order follows the order in which ``scan_solidity_file`` reports labels on
    one line. Assembly selector calls reuse the indirect-call labels.
    """
    return (
        ECRECOVER_LABEL,
        *library_patterns(),
        *indirect_patterns(),
        *P256_IMPLEMENTATION_LABELS,
        *precompile_patterns(),
    )


def _find_ecrecover_matches(line: str) -> list[str]:
    """Return the ``ecrecover`` label when the builtin appears on the line."""
    return [ECRECOVER_LABEL] if _ECRECOVER_PATTERN.search(line) else []


def _group_by_line(matches: list[tuple[int, str]]) -> dict[int, list[str]]:
    """Group ``(0-based line index, pattern)`` pairs by line, keeping their order.

    A pattern that two finders report on one line is kept once.
    """
    by_line: dict[int, list[str]] = {}
    for line_index, pattern in matches:
        patterns = by_line.setdefault(line_index, [])
        if pattern not in patterns:
            patterns.append(pattern)
    return by_line


def _extract_context_window(
    original_lines: list[str],
    line_index: int,
    window_size: int,
) -> str:
    """Slice ``window_size`` lines before and after ``line_index`` (0-based)."""
    start = max(0, line_index - window_size)
    end = min(len(original_lines), line_index + window_size + 1)
    return "".join(original_lines[start:end])


def _is_p256_implementation(prepared_source: str) -> bool:
    """Return True when the prepared source is an OpenZeppelin-style P256 library."""
    return _P256_LIBRARY_PATTERN.search(prepared_source) is not None


def _find_p256_matches(line: str, *, p256_implementation: bool) -> list[str]:
    """Return P256 verification labels present on a comment-stripped line."""
    matches: list[str] = []
    if _VERIFY_NATIVE_PATTERN.search(line):
        matches.append(VERIFY_NATIVE_LABEL)
    if _VERIFY_SOLIDITY_PATTERN.search(line):
        matches.append(VERIFY_SOLIDITY_LABEL)
    if p256_implementation and _P256_FUNCTION_VERIFY.search(line):
        matches.append(P256_VERIFY_LABEL)
    if p256_implementation and _P256_FUNCTION_RECOVERY.search(line):
        matches.append(P256_RECOVERY_LABEL)
    return matches


def _scan_line_for_sinks(line: str, *, p256_implementation: bool = False) -> list[str]:
    """Collect P256 implementation labels present on a single (comment-stripped) line.

    Library, indirect, assembly selector and precompile calls can span lines, so they are
    located on the whole source and merged in ``scan_solidity_file``.
    """
    return _find_p256_matches(line, p256_implementation=p256_implementation)


def scan_solidity_file(
    file_path: str,
    window_size: int = 15,
    *,
    follow_imports: bool = True,
    max_findings: int | None = None,
    max_context_chars: int | None = None,
) -> list[dict[str, str | int]]:
    """Scan a Solidity file for quantum-vulnerable cryptographic sinks.

    Args:
        file_path: Path to a ``.sol`` source file.
        window_size: Number of lines of context before and after each match.
        follow_imports: Read the files that the source imports with a relative
            path, to resolve constants they declare. Pass ``False`` for source
            that does not sit in its project, such as text pasted into a form.
        max_findings: Most findings to report, or ``None`` for no limit.
        max_context_chars: Most characters of sink lines and context windows to
            report in total, or ``None`` for no limit.

    Returns:
        A list of match dictionaries with keys ``file_path``, ``line_number``,
        ``matched_pattern``, ``sink_line`` and ``context_window``, and the signer
        answer for the finding in ``signer_support`` and ``signer_note`` (see
        ``scanner.signer_support``).

    Raises:
        ScanLimitError: The file has more findings than ``max_findings``, or
            their text is longer than ``max_context_chars``. The scan stops at
            the first finding past a limit.
    """
    path = Path(file_path)
    source = path.read_text(encoding="utf-8")

    def imported(stripped_source: str, readable_source: str) -> str:
        if not follow_imports:
            return ""
        return imported_constant_source(path, stripped_source, readable_source)

    return _scan(source, str(path), window_size, imported, max_findings, max_context_chars)


def scan_solidity_source(
    source: str,
    *,
    file_path: str = "source.sol",
    window_size: int = 15,
    imported_declarations: str = "",
    imported_for: Callable[[str, str], str] | None = None,
    max_findings: int | None = None,
    max_context_chars: int | None = None,
) -> list[dict[str, str | int]]:
    """Scan Solidity text for quantum-vulnerable cryptographic sinks.

    This is ``scan_solidity_file`` without the file: nothing is read from or
    written to disk, and imports are not followed. It gives the findings that
    ``scan_solidity_file(path, follow_imports=False)`` gives for a file holding
    ``source``.

    Args:
        source: The Solidity text. ``\\r\\n`` and ``\\r`` line ends are read as
            ``\\n``, as they are when a file is read.
        file_path: The name each finding reports as its ``file_path``.
        window_size: Number of lines of context before and after each match.
        imported_declarations: Prepared constant declarations to treat as
            imported (see ``scanner.imports``). Empty for source without a project.
        imported_for: A function that is given the prepared and the readable source
            and returns such declarations. When passed, it is used in place of
            ``imported_declarations``. ``scanner.source_set`` passes one that
            follows imports inside a set of sources.
        max_findings: Most findings to report, or ``None`` for no limit.
        max_context_chars: Most characters of sink lines and context windows to
            report in total, or ``None`` for no limit.

    Raises:
        ScanLimitError: As for ``scan_solidity_file``.
    """
    normalised = source.replace("\r\n", "\n").replace("\r", "\n")
    return _scan(
        normalised,
        file_path,
        window_size,
        imported_for or (lambda _stripped, _readable: imported_declarations),
        max_findings,
        max_context_chars,
    )


def _scan(
    source: str,
    file_path: str,
    window_size: int,
    imported_for: Callable[[str, str], str],
    max_findings: int | None,
    max_context_chars: int | None,
) -> list[dict[str, str | int]]:
    """Scan ``source``, whose line ends are all ``\\n``.

    ``imported_for`` is given the prepared and the readable source and returns
    the constant declarations that the file's imports make visible.
    """
    original_lines = source.splitlines(keepends=True)
    stripped_source = prepare_source_for_scan(source)
    stripped_lines = stripped_source.splitlines(keepends=True)

    # splitlines(keepends=True) drops a trailing empty line if source ends without
    # a newline; pad so indices stay aligned with original_lines.
    while len(stripped_lines) < len(original_lines):
        stripped_lines.append("")

    p256_implementation = _is_p256_implementation(stripped_source)
    readable_source = strip_solidity_comments(source)
    # Constants the file's relative imports make visible, read from those files.
    imported = imported_for(stripped_source, readable_source)
    library_matches = _group_by_line(find_library_calls(stripped_source))
    indirect_matches = _group_by_line(
        find_indirect_signature_calls(stripped_source, readable_source)
        + find_assembly_selector_calls(stripped_source, imported)
    )
    precompile_matches = _group_by_line(find_precompile_calls(stripped_source, imported))
    findings: list[dict[str, str | int]] = []
    context_chars = 0
    for index, stripped_line in enumerate(stripped_lines):
        line_matches = (
            _find_ecrecover_matches(stripped_line)
            + library_matches.get(index, [])
            + indirect_matches.get(index, [])
            + _scan_line_for_sinks(stripped_line, p256_implementation=p256_implementation)
            + precompile_matches.get(index, [])
        )
        if not line_matches:
            continue
        sink_line = original_lines[index].rstrip("\n\r")
        context_window = _extract_context_window(original_lines, index, window_size)
        for matched_pattern in line_matches:
            if max_findings is not None and len(findings) >= max_findings:
                raise ScanLimitError(f"more than {max_findings} findings")
            context_chars += len(sink_line) + len(context_window)
            if max_context_chars is not None and context_chars > max_context_chars:
                raise ScanLimitError(
                    f"findings quote more than {max_context_chars} characters of source"
                )
            findings.append(
                {
                    "file_path": file_path,
                    "line_number": index + 1,
                    "matched_pattern": matched_pattern,
                    "sink_line": sink_line,
                    "context_window": context_window,
                }
            )
    answers = assess_signer_support(
        stripped_source,
        [
            (int(finding["line_number"]) - 1, str(finding["matched_pattern"]))
            for finding in findings
        ],
    )
    for finding, answer in zip(findings, answers, strict=True):
        finding["signer_support"] = answer.support
        finding["signer_note"] = answer.note
        finding["signer_order"] = answer.order
        finding["expected_signer"] = answer.expected_signer
        finding["signature_form"] = answer.signature_form
        finding["key_check_note"] = answer.key_note
        finding["key_check_call"] = answer.key_call
    return findings
