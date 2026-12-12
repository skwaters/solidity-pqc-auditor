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

MAX_SOURCE_SET_FILES = 2_000
"""Most sources in a set from an untrusted caller, such as a deployed contract's source.

The verified source of a large protocol contract holds a few hundred files.
"""

MAX_SOURCE_SET_CHARS = 16_000_000
"""Most characters in all the sources of an untrusted set together."""

MAX_SOURCE_NAME_CHARS = 1_024
"""Longest name of one source in an untrusted set."""

MAX_SET_IMPORTED_CHARS = 16_000_000
"""Most characters of imported constant declarations read while scanning one set.

Each scanned source is given the constants its imports make visible, so a set in
which many sources import one large file of constants reads that file's constants
once for each of them.
"""

MAX_REMAPPINGS = 256
"""Most compiler remappings of an untrusted set that are used. The rest are ignored."""

MAX_FUNCTION_HEADER_CHARS = 4_096
"""Longest function header, from the parameter list to the body, that is followed.

A header holds the visibility, the modifiers and the return types. The longest in
the tracked, golden and held-out sources is a few hundred characters. A longer
one is treated like a declaration without a body.
"""

MAX_NOTE_NAME_CHARS = 64
"""Longest function name quoted whole in a signer note. A longer one is cut."""


class ScanLimitError(ValueError):
    """Raised when a scan would report more than the caller allowed."""
