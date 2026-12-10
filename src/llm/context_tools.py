"""Read-only source context tools for sink classification."""

from __future__ import annotations

import re
from pathlib import Path

ALLOWED_TOOLS = frozenset({"enclosing_function", "nearby_declarations"})
_FUNCTION_START = re.compile(r"\b(function|constructor|fallback|receive|modifier)\b")
_DECLARATION = re.compile(
    r"\b(function|modifier|event|struct|enum|mapping|using|contract|library|interface)\b"
)


class ContextToolError(Exception):
    """Raised when a context tool request is invalid or escapes the audit file."""


def resolve_audited_file(file_path: str | Path, requested_path: str | None = None) -> Path:
    """Return the audited file, rejecting any path that leaves that file."""
    audited = Path(file_path).resolve()
    if requested_path is None or requested_path == "":
        return audited
    requested = Path(requested_path)
    resolved = (
        requested.resolve() if requested.is_absolute() else (audited.parent / requested).resolve()
    )
    if resolved != audited:
        raise ContextToolError(f"tool path escapes the audited file: {requested_path}")
    return audited


def _read_lines(path: Path) -> list[str]:
    if not path.is_file():
        raise ContextToolError(f"audited source is not readable: {path}")
    return path.read_text(encoding="utf-8").splitlines()


def enclosing_function(
    file_path: str | Path,
    line_number: int,
    *,
    requested_path: str | None = None,
) -> str:
    """Return the enclosing function text around ``line_number``."""
    if line_number < 1:
        raise ContextToolError("line_number must be a positive 1-based integer")
    path = resolve_audited_file(file_path, requested_path)
    lines = _read_lines(path)
    if line_number > len(lines):
        raise ContextToolError(f"line_number {line_number} is outside {path.name}")

    start = 0
    for index in range(line_number - 1, -1, -1):
        if _FUNCTION_START.search(lines[index]):
            start = index
            break
    end = len(lines)
    for index in range(line_number, len(lines)):
        if _FUNCTION_START.search(lines[index]) and index != start:
            end = index
            break
    return "\n".join(lines[start:end])


def nearby_declarations(
    file_path: str | Path,
    line_number: int,
    *,
    requested_path: str | None = None,
    radius: int = 40,
) -> str:
    """Return nearby declaration lines around ``line_number``."""
    if line_number < 1:
        raise ContextToolError("line_number must be a positive 1-based integer")
    if radius < 0:
        raise ContextToolError("radius must be >= 0")
    path = resolve_audited_file(file_path, requested_path)
    lines = _read_lines(path)
    if line_number > len(lines):
        raise ContextToolError(f"line_number {line_number} is outside {path.name}")
    start = max(0, line_number - 1 - radius)
    end = min(len(lines), line_number + radius)
    selected = [
        f"{index + 1}: {lines[index]}"
        for index in range(start, end)
        if _DECLARATION.search(lines[index])
    ]
    return "\n".join(selected)


def execute_context_tool(
    name: str,
    *,
    file_path: str | Path,
    line_number: int,
    arguments: dict[str, object] | None = None,
) -> str:
    """Execute one allowlisted read-only context tool."""
    if name not in ALLOWED_TOOLS:
        raise ContextToolError(f"disallowed tool: {name}")
    args = arguments or {}
    requested = args.get("path")
    requested_path = str(requested) if requested is not None else None
    if name == "enclosing_function":
        return enclosing_function(file_path, line_number, requested_path=requested_path)
    return nearby_declarations(file_path, line_number, requested_path=requested_path)
