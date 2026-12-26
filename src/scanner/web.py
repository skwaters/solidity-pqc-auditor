"""Entry point for running the scanner where there is no file system to trust.

The website runs this module in the visitor's browser under Pyodide. It takes
text and returns text: the source goes in as a string and the findings come back
as JSON. Nothing is read from or written to disk and nothing is sent anywhere.

The source is from a stranger, so the limits for untrusted source apply, and
``scan_to_json`` never raises: whatever goes wrong becomes an error message in
the JSON. Standard library only.
"""

from __future__ import annotations

import json

from scanner.limits import (
    MAX_FILE_NAME_CHARS,
    MAX_UNTRUSTED_CONTEXT_CHARS,
    MAX_UNTRUSTED_FINDINGS,
    ScanLimitError,
)
from scanner.sink_scanner import scan_solidity_source

WEB_MAX_SOURCE_CHARS = 300_000
"""Longest source the page scans: five times the largest file in the repository."""

WEB_WINDOW_SIZE = 15
"""Lines of context either side of a finding, as the command line shows by default."""

DEFAULT_FILE_NAME = "pasted.sol"

_FINDING_KEYS = (
    "file_path",
    "line_number",
    "matched_pattern",
    "sink_line",
    "context_window",
    "signer_support",
    "signer_note",
    "signer_order",
    "expected_signer",
    "signature_form",
    "key_check_note",
    "key_check_call",
)


def scan_to_json(source: object, file_name: object = DEFAULT_FILE_NAME) -> str:
    """Scan Solidity text and return the outcome as JSON. Never raises.

    The result is ``{"ok": true, "findings": [...]}``, where each finding has
    ``file_path``, ``line_number``, ``matched_pattern``, ``sink_line``,
    ``context_window``, ``signer_support``, ``signer_note``, ``signer_order``,
    ``expected_signer``, ``signature_form``, ``key_check_note`` and
    ``key_check_call``, or ``{"ok": false, "error": "..."}`` with a message that
    can be shown to the visitor.

    Args:
        source: The Solidity text. Anything but a string is refused.
        file_name: What to call the source in the findings. A name that is not a
            usable string is replaced by ``pasted.sol``.
    """
    try:
        return json.dumps(_scan(source, file_name))
    except ScanLimitError:
        return _error(
            "The report for this source is too large to show. The page lists up to "
            f"{MAX_UNTRUSTED_FINDINGS:,} findings that quote up to "
            f"{MAX_UNTRUSTED_CONTEXT_CHARS:,} characters of source."
        )
    except Exception:  # the page must get an answer, whatever failed
        return _error("The scanner could not read this source.")


def _scan(source: object, file_name: object) -> dict[str, object]:
    if not isinstance(source, str):
        return {"ok": False, "error": "The source must be text."}
    if len(source) > WEB_MAX_SOURCE_CHARS:
        return {
            "ok": False,
            "error": f"The source is longer than {WEB_MAX_SOURCE_CHARS:,} characters.",
        }
    if not source.strip():
        return {"ok": False, "error": "Paste Solidity source before scanning."}
    findings = scan_solidity_source(
        source,
        file_path=_display_name(file_name),
        window_size=WEB_WINDOW_SIZE,
        max_findings=MAX_UNTRUSTED_FINDINGS,
        max_context_chars=MAX_UNTRUSTED_CONTEXT_CHARS,
    )
    return {
        "ok": True,
        "findings": [{key: finding[key] for key in _FINDING_KEYS} for finding in findings],
    }


def _display_name(file_name: object) -> str:
    """``file_name`` if it is a short printable string, else the default name."""
    if (
        isinstance(file_name, str)
        and 0 < len(file_name) <= MAX_FILE_NAME_CHARS
        and file_name.isprintable()
    ):
        return file_name
    return DEFAULT_FILE_NAME


def _error(message: str) -> str:
    return json.dumps({"ok": False, "error": message})
