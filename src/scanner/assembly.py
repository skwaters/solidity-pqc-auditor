"""Locate inline assembly blocks and the call builtins inside them.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from scanner.brackets import matching_close, split_arguments

_ASSEMBLY_OPEN = re.compile(
    r'\bassembly\b\s*(?:"[^"\n]*"\s*)?(?:\(\s*"[^"\n]*"(?:\s*,\s*"[^"\n]*")*\s*\)\s*)?\{'
)
_YUL_CALL = re.compile(r"(?<![.\w$])(staticcall|delegatecall|callcode|call)\s*\(")


@dataclass(frozen=True)
class YulCall:
    """One call builtin inside an assembly block.

    Attributes:
        offset: Offset of the call keyword in the source.
        keyword: ``call``, ``staticcall``, ``delegatecall`` or ``callcode``.
        arguments: The call's arguments as written, split at top-level commas.
    """

    offset: int
    keyword: str
    arguments: tuple[str, ...]


def assembly_blocks(source: str) -> list[tuple[int, int]]:
    """Return ``(start, end)`` offsets of each assembly block body.

    Blocks do not overlap. Solidity has no nested assembly blocks, so an
    ``assembly {`` found inside a block is part of that block's body. A block that
    never closes runs to the end of the source.
    """
    blocks: list[tuple[int, int]] = []
    covered_until = -1
    for match in _ASSEMBLY_OPEN.finditer(source):
        open_index = match.end() - 1
        if open_index < covered_until:
            continue
        close_index = matching_close(source, open_index)
        covered_until = len(source) if close_index is None else close_index
        blocks.append((open_index, covered_until))
    return blocks


def yul_calls(source: str, start: int, end: int) -> Iterator[YulCall]:
    """Yield each call builtin between ``start`` and ``end``, in source order.

    A call whose brackets never close is skipped, and so is one whose brackets are
    more than ``scanner.limits.MAX_CALL_SPAN`` characters apart.
    """
    for match in _YUL_CALL.finditer(source, start, end):
        arguments = split_arguments(source, match.end() - 1)
        if arguments is not None:
            yield YulCall(
                offset=match.start(1),
                keyword=match.group(1),
                arguments=tuple(arguments),
            )
