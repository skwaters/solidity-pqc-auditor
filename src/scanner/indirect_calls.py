"""Locate signature checks that another contract performs on the caller's behalf.

Five indirect dependencies are tracked:

* ``isValidSignature`` (ERC-1271): validation is delegated to the signer contract,
  so the scheme is whatever that contract implements.
* ERC-20 ``permit`` with ``v, r, s``: the token verifies a secp256k1 signature from
  the owner. Seven arguments is ERC-2612 and eight is the DAI-style permit.
* ERC-721 ``permit`` with ``v, r, s`` and six arguments, as Uniswap v3 positions have.
* Permit2: ``permitTransferFrom`` and ``permitWitnessTransferFrom`` on any receiver,
  and a three-argument ``permit`` on a receiver whose name says it is Permit2.
* ERC-4337 validation, the calls an EntryPoint makes to have a user operation
  approved: three-argument ``validateUserOp`` on the account and
  ``validatePaymasterUserOp`` on the paymaster, and two-argument
  ``validateSignatures`` on a receiver whose name says it is an aggregator. The
  two-argument ``validateUserOp`` of an ERC-7579 validator module is not reported.

Only external calls are sinks: a member call such as ``token.permit(...)`` or the
same function encoded for a low-level call with ``abi.encodeCall``,
``abi.encodeWithSelector`` or ``abi.encodeWithSignature``. Declarations,
implementations and ``.selector`` comparisons are not.

Call options in braces may stand between the function name and its arguments,
as in ``IAccount(sender).validateUserOp{gas: g}(...)``.

A member call is reported on the line that holds the function name. So is an
encoded call, unless the encoder is the argument of a ``.call``, ``.staticcall``
or ``.delegatecall``: that one is reported on the line that holds the call
keyword, as assembly and precompile calls are.

A permit is told apart by its argument count, because the scanner does not know
argument types. A seven-argument permit on another token standard is therefore
reported as an ERC-20 permit. Permits that pass the signature as ``bytes`` to a
token (ERC-4494, Uniswap v4 positions) are not reported: their argument counts
are shared with unrelated functions named ``permit``.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from scanner.brackets import argument_count, argument_spans, matching_close, receiver_before
from scanner.limits import MAX_EXPRESSION_CHARS
from scanner.signature_functions import (
    ERC20_PERMIT_PATTERN,
    ERC721_PERMIT_PATTERN,
    ERC1271_PATTERN,
    ERC4337_ACCOUNT_PATTERN,
    ERC4337_AGGREGATOR_PATTERN,
    ERC4337_PAYMASTER_PATTERN,
    PATTERN_BY_SELECTOR,
    PERMIT2_PATTERN,
    pattern_for_signature,
)
from scanner.source_lines import line_index, line_starts

# permit(owner, spender, value, deadline, v, r, s)
_ERC2612_PERMIT_ARGUMENTS = 7
# permit(holder, spender, nonce, expiry, allowed, v, r, s)
_DAI_PERMIT_ARGUMENTS = 8
# permit(spender, tokenId, deadline, v, r, s)
_ERC721_PERMIT_ARGUMENTS = 6
# permit(owner, permitSingle or permitBatch, signature)
_PERMIT2_PERMIT_ARGUMENTS = 3
# permitTransferFrom(permit, transferDetails, owner, signature)
_PERMIT2_TRANSFER_ARGUMENTS = 4
# permitWitnessTransferFrom(permit, transferDetails, owner, witness, witnessTypeString, signature)
_PERMIT2_WITNESS_TRANSFER_ARGUMENTS = 6

# validateUserOp(userOp, userOpHash, missingAccountFunds)
_ERC4337_ACCOUNT_ARGUMENTS = 3
# validatePaymasterUserOp(userOp, userOpHash, maxCost)
_ERC4337_PAYMASTER_ARGUMENTS = 3
# validateSignatures(userOps, signature)
_ERC4337_AGGREGATOR_ARGUMENTS = 2

# A three-argument ``permit`` is too common a shape to report on its own, so the
# receiver or interface must name Permit2 or one of its two interfaces.
_PERMIT2_NAME = re.compile(r"permit2|allowancetransfer|signaturetransfer", re.IGNORECASE)

# ``validateSignatures`` is a name other protocols use for their own checks, so the
# receiver or interface must say it is an aggregator.
_AGGREGATOR_NAME = re.compile(r"aggregator", re.IGNORECASE)

_NAME_CHARACTER = re.compile(r"[\w$]")
_LOW_LEVEL_CALL = re.compile(r"\.\s*(?P<keyword>staticcall|delegatecall|call)\s*(?P<open>[({])")
_HEX_LITERAL = re.compile(r"0[xX][0-9a-fA-F]+")
_BYTES4_CAST = re.compile(r"bytes4\s*\(\s*(0[xX][0-9a-fA-F]+)\s*\)")


@dataclass(frozen=True)
class IndirectRule:
    """One externally verified signature function.

    Attributes:
        pattern: The ``matched_pattern`` label reported for a call.
        function: The function name as it appears in source.
        argument_counts: Allowed numbers of arguments, or ``None`` for any.
        receiver: When set, the receiver of a member call, or the interface in an
            encoded call, must match it.
    """

    pattern: str
    function: str
    argument_counts: frozenset[int] | None = None
    receiver: re.Pattern[str] | None = None


INDIRECT_RULES: tuple[IndirectRule, ...] = (
    IndirectRule(pattern=ERC1271_PATTERN, function="isValidSignature"),
    IndirectRule(
        pattern=ERC20_PERMIT_PATTERN,
        function="permit",
        argument_counts=frozenset({_ERC2612_PERMIT_ARGUMENTS, _DAI_PERMIT_ARGUMENTS}),
    ),
    IndirectRule(
        pattern=ERC721_PERMIT_PATTERN,
        function="permit",
        argument_counts=frozenset({_ERC721_PERMIT_ARGUMENTS}),
    ),
    IndirectRule(
        pattern=PERMIT2_PATTERN,
        function="permit",
        argument_counts=frozenset({_PERMIT2_PERMIT_ARGUMENTS}),
        receiver=_PERMIT2_NAME,
    ),
    IndirectRule(
        pattern=PERMIT2_PATTERN,
        function="permitTransferFrom",
        argument_counts=frozenset({_PERMIT2_TRANSFER_ARGUMENTS}),
    ),
    IndirectRule(
        pattern=PERMIT2_PATTERN,
        function="permitWitnessTransferFrom",
        argument_counts=frozenset({_PERMIT2_WITNESS_TRANSFER_ARGUMENTS}),
    ),
    IndirectRule(
        pattern=ERC4337_ACCOUNT_PATTERN,
        function="validateUserOp",
        argument_counts=frozenset({_ERC4337_ACCOUNT_ARGUMENTS}),
    ),
    IndirectRule(
        pattern=ERC4337_PAYMASTER_PATTERN,
        function="validatePaymasterUserOp",
        argument_counts=frozenset({_ERC4337_PAYMASTER_ARGUMENTS}),
    ),
    IndirectRule(
        pattern=ERC4337_AGGREGATOR_PATTERN,
        function="validateSignatures",
        argument_counts=frozenset({_ERC4337_AGGREGATOR_ARGUMENTS}),
        receiver=_AGGREGATOR_NAME,
    ),
)


def indirect_patterns() -> tuple[str, ...]:
    """Every ``matched_pattern`` label this module can report, each listed once."""
    return tuple(dict.fromkeys(rule.pattern for rule in INDIRECT_RULES))


def find_indirect_signature_calls(
    prepared_source: str,
    readable_source: str | None = None,
) -> list[tuple[int, str]]:
    """Return ``(0-based line index, pattern)`` for each indirect signature call.

    The line is the one holding the function name, or the call keyword when an
    encoded call is the argument of a low-level call. Results are ordered by
    line, then by rule order. A pattern is reported once per line.

    ``readable_source`` is the same file with comments stripped and strings kept.
    It is needed to read the signature in ``abi.encodeWithSignature("...")``; without
    it that form is not reported.
    """
    starts = line_starts(prepared_source)
    order = {pattern: index for index, pattern in enumerate(indirect_patterns())}
    hits: set[tuple[int, int]] = set()
    encoded: list[tuple[EncodedCall, str]] = []
    for rule in INDIRECT_RULES:
        for offset in _member_call_offsets(prepared_source, rule):
            hits.add((line_index(starts, offset), order[rule.pattern]))
        for call in _encode_call_offsets(prepared_source, rule):
            encoded.append((call, rule.pattern))
        for call in _encode_with_selector_offsets(prepared_source, rule):
            encoded.append((call, rule.pattern))
    encoded.extend(_literal_selector_offsets(prepared_source))
    if readable_source is not None:
        encoded.extend(_encode_with_signature_offsets(prepared_source, readable_source))
    if encoded:
        senders = low_level_call_arguments(prepared_source)
        for call, pattern in encoded:
            offset = senders.get(call.encoder, call.name)
            hits.add((line_index(starts, offset), order[pattern]))
    patterns = indirect_patterns()
    return [(line, patterns[index]) for line, index in sorted(hits)]


@dataclass(frozen=True)
class EncodedCall:
    """One tracked function encoded with ``abi.encode...``.

    Attributes:
        encoder: Offset of ``abi`` in the encoder expression.
        name: Offset of the function name, selector or signature it encodes.
    """

    encoder: int
    name: int


def low_level_call_arguments(source: str) -> dict[int, int]:
    """Map where the argument of each low-level call starts to its call keyword.

    For ``target.staticcall(abi.encodeCall(...))`` the key is the offset of
    ``abi`` and the value is the offset of ``staticcall``. Call options in
    braces, as in ``target.call{gas: g}(data)``, are stepped over. A call whose
    options never close, or are not followed by ``(``, is left out.
    """
    arguments: dict[int, int] = {}
    for match in _LOW_LEVEL_CALL.finditer(source):
        open_index = _arguments_open(source, match.start("open"))
        if open_index is None:
            continue
        arguments[_after_space(source, open_index + 1)] = match.start("keyword")
    return arguments


def _after_space(source: str, index: int) -> int:
    """The first offset at or after ``index`` that is not white space."""
    while index < len(source) and source[index].isspace():
        index += 1
    return index


def _has_expected_arguments(count: int | None, expected: frozenset[int] | None) -> bool:
    """True when a call closes and has one of the ``expected`` numbers of arguments.

    Arguments are counted and never copied, so a very long call costs no more
    than a short one.
    """
    if count is None:
        return False
    return expected is None or count in expected


def _names_receiver(text: str, rule: IndirectRule) -> bool:
    """True when ``rule`` has no receiver requirement or ``text`` meets it."""
    return rule.receiver is None or rule.receiver.search(text) is not None


def _member_call_offsets(source: str, rule: IndirectRule) -> Iterator[int]:
    """``receiver.function(...)``, except ``super.function(...)`` which stays internal.

    Call options in braces, as in ``receiver.function{gas: g}(...)``, are stepped
    over. Options that never close, or are not followed by ``(``, are not a call.
    """
    pattern = re.compile(rf"\.\s*(?P<name>{re.escape(rule.function)})\s*(?P<open>[({{])")
    for match in pattern.finditer(source):
        receiver = receiver_before(source, match.start())
        if receiver == "super":
            continue
        if not _names_receiver(receiver or _trailing_name(source, match.start()), rule):
            continue
        open_index = _arguments_open(source, match.start("open"))
        if open_index is None:
            continue
        count = argument_count(source, open_index)
        if _has_expected_arguments(count, rule.argument_counts):
            yield match.start("name")


def _arguments_open(source: str, open_index: int) -> int | None:
    """Where the arguments of a call open, given the bracket after its name.

    That bracket is the ``(`` itself, or the ``{`` of call options that the
    ``(`` follows. ``None`` when the options never close or no ``(`` follows.
    """
    if source[open_index] == "(":
        return open_index
    close_index = matching_close(source, open_index)
    if close_index is None:
        return None
    after = _after_space(source, close_index + 1)
    if after >= len(source) or source[after] != "(":
        return None
    return after


def _trailing_name(source: str, dot_index: int) -> str:
    """The identifier just before a dot, such as ``permit2`` in ``config.permit2.permit``.

    ``receiver_before`` gives no receiver for a member access, because it cannot say
    what the member holds. The member's own name is still enough for a name check.
    """
    end = dot_index
    while end > 0 and source[end - 1].isspace():
        end -= 1
    start = end
    while start > 0 and _NAME_CHARACTER.fullmatch(source[start - 1]) is not None:
        start -= 1
    return source[start:end]


def _encode_call_offsets(source: str, rule: IndirectRule) -> Iterator[EncodedCall]:
    """``abi.encodeCall(Interface.function, (arguments))``."""
    pattern = re.compile(
        rf"\babi\s*\.\s*encodeCall\s*(?P<open>\()\s*(?P<path>(?:[\w$]+\s*\.\s*)+)"
        rf"(?P<name>{re.escape(rule.function)})\s*,"
    )
    for match in pattern.finditer(source):
        if not _names_receiver(match.group("path"), rule):
            continue
        outer = argument_spans(source, match.start("open"))
        if outer is None or len(outer) != 2:
            continue
        if _has_expected_arguments(_tuple_item_count(source, *outer[1]), rule.argument_counts):
            yield EncodedCall(match.start(), match.start("name"))


def _encode_with_selector_offsets(source: str, rule: IndirectRule) -> Iterator[EncodedCall]:
    """``abi.encodeWithSelector(Interface.function.selector, arguments...)``."""
    pattern = re.compile(
        rf"\babi\s*\.\s*encodeWithSelector\s*(?P<open>\()\s*(?P<path>(?:[\w$]+\s*\.\s*)+)"
        rf"(?P<name>{re.escape(rule.function)})\s*\.\s*selector\s*[,)]"
    )
    for match in pattern.finditer(source):
        if not _names_receiver(match.group("path"), rule):
            continue
        count = argument_count(source, match.start("open"))
        if count is None:
            continue
        # The first argument is the selector.
        if _has_expected_arguments(count - 1, rule.argument_counts):
            yield EncodedCall(match.start(), match.start("name"))


_ENCODE_WITH_SELECTOR = re.compile(r"\babi\s*\.\s*(?P<name>encodeWithSelector)\s*(?P<open>\()")
_ENCODE_WITH_SIGNATURE = re.compile(r"\babi\s*\.\s*encodeWithSignature\s*\(\s*(?P<quote>[\"'])")


def _literal_selector_offsets(source: str) -> Iterator[tuple[EncodedCall, str]]:
    """``abi.encodeWithSelector(0x1626ba7e, ...)``, bare or wrapped in ``bytes4(...)``."""
    for match in _ENCODE_WITH_SELECTOR.finditer(source):
        spans = argument_spans(source, match.start("open"))
        if not spans:
            continue
        start, end = spans[0]
        if end - start > MAX_EXPRESSION_CHARS:
            continue
        first = "".join(source[start:end].split())
        cast = _BYTES4_CAST.fullmatch(first)
        literal = cast.group(1) if cast is not None else first
        if _HEX_LITERAL.fullmatch(literal) is None:
            continue
        pattern = PATTERN_BY_SELECTOR.get(int(literal, 16))
        if pattern is not None:
            yield EncodedCall(match.start(), match.start("name")), pattern


def _encode_with_signature_offsets(
    prepared: str, readable: str
) -> Iterator[tuple[EncodedCall, str]]:
    """``abi.encodeWithSignature("isValidSignature(bytes32,bytes)", ...)``.

    The call is found in the prepared source, so that one inside a comment or a
    string is ignored. The signature is then read from ``readable`` at the same
    offsets. The name offset is where the signature text starts.
    """
    if len(readable) != len(prepared):
        return
    for match in _ENCODE_WITH_SIGNATURE.finditer(prepared):
        start = match.end("quote")
        end = prepared.find(match.group("quote"), start)
        if end == -1:
            continue
        pattern = pattern_for_signature(readable[start:end])
        if pattern is not None:
            yield EncodedCall(match.start(), start), pattern


def _tuple_item_count(source: str, start: int, end: int) -> int | None:
    """How many items the tuple in ``source[start:end]`` has, such as 2 for ``(hash, signature)``.

    ``None`` when the text does not start with ``(`` and end with ``)``.
    """
    while start < end and source[start].isspace():
        start += 1
    while end > start and source[end - 1].isspace():
        end -= 1
    if start == end or source[start] != "(" or source[end - 1] != ")":
        return None
    return argument_count(source, start)
