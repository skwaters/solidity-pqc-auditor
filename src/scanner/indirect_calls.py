"""Locate signature checks that another contract performs on the caller's behalf.

Two indirect dependencies are tracked:

* ``isValidSignature`` (ERC-1271): validation is delegated to the signer contract,
  so the scheme is whatever that contract implements.
* ``permit`` (ERC-2612): the token verifies a secp256k1 signature from the owner.

Only external calls are sinks: a member call such as ``token.permit(...)`` or the
same function encoded for a low-level call with ``abi.encodeCall`` or
``abi.encodeWithSelector``. Declarations, implementations and ``.selector``
comparisons are not.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from scanner.brackets import receiver_before, split_arguments
from scanner.source_lines import line_index, line_starts

# permit(owner, spender, value, deadline, v, r, s)
_ERC2612_PERMIT_ARGUMENTS = 7


@dataclass(frozen=True)
class IndirectRule:
    """One externally verified signature function.

    Attributes:
        pattern: The ``matched_pattern`` label reported for a call.
        function: The function name as it appears in source.
        argument_count: Required number of arguments, or ``None`` for any.
    """

    pattern: str
    function: str
    argument_count: int | None = None


INDIRECT_RULES: tuple[IndirectRule, ...] = (
    IndirectRule(pattern="isValidSignature", function="isValidSignature"),
    IndirectRule(
        pattern="permit",
        function="permit",
        argument_count=_ERC2612_PERMIT_ARGUMENTS,
    ),
)


def indirect_patterns() -> tuple[str, ...]:
    """Every ``matched_pattern`` label this module can report."""
    return tuple(rule.pattern for rule in INDIRECT_RULES)


def find_indirect_signature_calls(prepared_source: str) -> list[tuple[int, str]]:
    """Return ``(0-based line index, pattern)`` for each indirect signature call.

    The line is the one holding the function name. Results are ordered by line,
    then by rule order. A pattern is reported once per line.
    """
    starts = line_starts(prepared_source)
    hits: set[tuple[int, int]] = set()
    for rule_index, rule in enumerate(INDIRECT_RULES):
        for offset in _call_offsets(prepared_source, rule):
            hits.add((line_index(starts, offset), rule_index))
    return [(line, INDIRECT_RULES[rule_index].pattern) for line, rule_index in sorted(hits)]


def _call_offsets(source: str, rule: IndirectRule) -> Iterator[int]:
    """Offsets of the function name in each external call for ``rule``."""
    yield from _member_call_offsets(source, rule)
    yield from _encode_call_offsets(source, rule)
    yield from _encode_with_selector_offsets(source, rule)


def _has_expected_arguments(arguments: list[str] | None, expected: int | None) -> bool:
    if arguments is None:
        return False
    return expected is None or len(arguments) == expected


def _member_call_offsets(source: str, rule: IndirectRule) -> Iterator[int]:
    """``receiver.function(...)``, except ``super.function(...)`` which stays internal."""
    pattern = re.compile(rf"\.\s*(?P<name>{re.escape(rule.function)})\s*(?P<open>\()")
    for match in pattern.finditer(source):
        if receiver_before(source, match.start()) == "super":
            continue
        arguments = split_arguments(source, match.start("open"))
        if _has_expected_arguments(arguments, rule.argument_count):
            yield match.start("name")


def _encode_call_offsets(source: str, rule: IndirectRule) -> Iterator[int]:
    """``abi.encodeCall(Interface.function, (arguments))``."""
    pattern = re.compile(
        rf"\babi\s*\.\s*encodeCall\s*(?P<open>\()\s*(?:[\w$]+\s*\.\s*)+"
        rf"(?P<name>{re.escape(rule.function)})\s*,"
    )
    for match in pattern.finditer(source):
        outer = split_arguments(source, match.start("open"))
        if outer is None or len(outer) != 2:
            continue
        if _has_expected_arguments(_tuple_items(outer[1]), rule.argument_count):
            yield match.start("name")


def _encode_with_selector_offsets(source: str, rule: IndirectRule) -> Iterator[int]:
    """``abi.encodeWithSelector(Interface.function.selector, arguments...)``."""
    pattern = re.compile(
        rf"\babi\s*\.\s*encodeWithSelector\s*(?P<open>\()\s*(?:[\w$]+\s*\.\s*)+"
        rf"(?P<name>{re.escape(rule.function)})\s*\.\s*selector\s*[,)]"
    )
    for match in pattern.finditer(source):
        outer = split_arguments(source, match.start("open"))
        if outer is None:
            continue
        if _has_expected_arguments(outer[1:], rule.argument_count):
            yield match.start("name")


def _tuple_items(expression: str) -> list[str] | None:
    """Split a parenthesised tuple such as ``(hash, signature)`` into its items."""
    text = expression.strip()
    if not text.startswith("("):
        return None
    items = split_arguments(text, 0)
    if items is None or text[len(text) - 1] != ")":
        return None
    return items
