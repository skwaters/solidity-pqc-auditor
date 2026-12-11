"""Map character offsets in a source string to line indexes."""

from __future__ import annotations

from bisect import bisect_right


def line_starts(source: str) -> list[int]:
    """Offsets where each line begins, split the same way as ``str.splitlines``."""
    starts = [0]
    for line in source.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return starts[:-1] or [0]


def line_index(starts: list[int], offset: int) -> int:
    """Return the 0-based index of the line that contains ``offset``."""
    return bisect_right(starts, offset) - 1
