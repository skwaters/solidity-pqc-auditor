"""Limits that keep one scan's cost proportional to the size of its input.

The scanner may be given text written to be slow to scan. Each limit bounds the
work one piece of syntax can cause. They are set far above anything in real
Solidity: across the tracked, golden and held-out sources the longest call spans
about 1,300 characters and the longest address or selector expression about 80.

Standard library only.
"""

from __future__ import annotations

MAX_CALL_SPAN = 20_000
"""Longest span, in characters, between a call's brackets whose arguments are read.

A longer call is treated like one whose brackets never close. Counting a call's
arguments has no such limit, because it copies nothing.
"""

MAX_EXPRESSION_CHARS = 256
"""Longest pointer, selector or address expression that is resolved to a value."""

MAX_RECEIVER_CHARS = 1024
"""Longest bracketed receiver of a member call that is read, as in ``Type(x).call``."""

MAX_SOURCE_CHARS = 1_000_000
"""Longest source text accepted from a caller that is not trusted, such as the API."""

MAX_WINDOW_SIZE = 200
"""Most context lines either side of a finding that an untrusted caller may ask for."""

MAX_FILE_NAME_CHARS = 255
"""Longest display file name accepted with pasted source."""

MAX_UNTRUSTED_FINDINGS = 500
"""Most findings reported for source from an untrusted caller.

The largest count in any tracked, golden or held-out file is 16.
"""

MAX_UNTRUSTED_CONTEXT_CHARS = 5_000_000
"""Most characters of sink lines and context reported for untrusted source.

Every finding repeats the lines around it, so a source built from many short
sinks, or a few sinks between very long lines, could ask for a report hundreds
of times its own size.
"""


class ScanLimitError(ValueError):
    """Raised when a scan would report more than the caller allowed."""
