"""Which signers each signature check can accept: a key holder, a contract, or either.

``ecrecover`` and the ECDSA libraries return an address derived from a secp256k1
public key. A contract account has no such key, so it can never be the signer
they recover. An ERC-1271 call asks the signer contract, which chooses its own
scheme. This module says, for each finding of one source file, which of the two
the code around it offers.

An ERC-4337 ``validateUserOp`` or ``validatePaymasterUserOp`` call is answered
without a look at the code around it. The contract called approves for itself,
so the party is a contract whatever else the function checks, and a key
recovery beside the call is about someone else.

The answer is worked out in five steps.

1. What the call on the line accepts, from its label and the line alone
   (``line_kind``). An ``ecrecover`` call that does arithmetic on a curve point
   is told apart here (``scanner.point_arithmetic``). One that only multiplies a
   point is answered as not applicable. One that checks a combination with the
   generator, as a Schnorr signature is verified, is a check that needs a key:
   it is placed like a key recovery and described in its own words.
2. Which function the line belongs to, and which functions call which. A call
   is matched by its name and its number of arguments, inside this one file.
3. For a key recovery: whether an external or public function of a contract
   reaches it without also reaching an ERC-1271 check. The same in reverse for
   an ERC-1271 check.
4. Where one function reaches both kinds from two of its lines: whether the two
   are about one signer. Each line's signer is read where the line names it as
   a plain name, and two lines whose names differ are two checks of two
   parties (``_Split``). Lines whose signer cannot be read are taken to be
   about one signer, as are two names when one is worked out from the other.

5. For a line that asks a contract signer, and is answered as accepting one:
   whether the signature it hands on can only be 64 or 65 bytes long
   (``scanner.signature_length``). A contract signer is then asked, but no
   longer signature can reach it, and the answer says so
   (``CONTRACT_FIXED_LENGTH``). A key recovery is answered the same way when
   every line of its own function that asks a contract hands on such a signature.

What this cannot see is stated in each answer: a function in another file, a
call made through a variable, and a signer that is not written as a plain name
on the line of its check. Step 4 goes by names. A function that gives one
account two unrelated names is read as checking two parties.

Functions here expect prepared source (comments stripped, strings masked).
Deterministic. Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from scanner.brackets import BracketMap, bracket_map
from scanner.check_order import CODE_FIRST, KEY_FIRST, NOT_READ, CheckOrders, Reading
from scanner.functions import (
    CONSTRUCTOR,
    FALLBACK,
    FILE_LEVEL,
    FUNCTION,
    IDENTIFIER,
    LIBRARY,
    MODIFIER,
    RECEIVE,
    FunctionScope,
    find_containers,
    find_functions,
    function_index_at_line,
)
from scanner.key_check import BYTES, FIXED_VALUES, FROM_SIGNATURE, NAMED, KeyCheck, KeyCheckReader
from scanner.limits import MAX_NOTE_NAME_CHARS
from scanner.point_arithmetic import COMBINES, MULTIPLIES, FunctionWrites, point_arithmetic
from scanner.signature_length import PACKED, REQUIRED, VALUES, FixedSignature, SignatureReader

# What the call on one line accepts.
KEY = "KEY"
CONTRACT = "CONTRACT"
EITHER = "EITHER"
CALLEE = "CALLEE"
ASKED = "ASKED"
NO_ACCOUNT = "NO_ACCOUNT"
# ``ecrecover`` given a zero hash, to multiply a curve point. Decided from the
# call and its function (``scanner.point_arithmetic``), not from the label.
POINT = "POINT"

# The answer for a finding. ``schemas.audit_schema.SignerSupport`` has the same values.
KEY_ONLY = "KEY_ONLY"
CONTRACT_ONLY = "CONTRACT_ONLY"
KEY_OR_CONTRACT = "KEY_OR_CONTRACT"
CONTRACT_FIXED_LENGTH = "CONTRACT_FIXED_LENGTH"
CALLERS_UNKNOWN = "CALLERS_UNKNOWN"
NOT_REACHED = "NOT_REACHED"
CALLEE_DECIDES = "CALLEE_DECIDES"
NOT_APPLICABLE = "NOT_APPLICABLE"
NOT_ASSESSED = "NOT_ASSESSED"

SUPPORT_VALUES: tuple[str, ...] = (
    KEY_ONLY,
    CONTRACT_ONLY,
    KEY_OR_CONTRACT,
    CONTRACT_FIXED_LENGTH,
    CALLERS_UNKNOWN,
    NOT_REACHED,
    CALLEE_DECIDES,
    NOT_APPLICABLE,
    NOT_ASSESSED,
)

_CHECKER_LABELS = ("SignatureChecker.", "SignatureCheckerLib.")

# Every label the scanner reports, with what its call accepts. A test compares
# the keys with ``scanner_patterns()``, so a new label must be given a kind.
LABEL_KINDS: dict[str, str] = {
    "ecrecover": KEY,
    "0x01": KEY,
    "ECDSA.": KEY,
    "SignatureChecker.": EITHER,
    "SignatureCheckerLib.": EITHER,
    "Permit2.": EITHER,
    "isValidSignature": CONTRACT,
    "permit": CALLEE,
    "ERC721.permit": CALLEE,
    "validateUserOp": ASKED,
    "validatePaymasterUserOp": ASKED,
    "validateSignatures": CALLEE,
    "P256.": NO_ACCOUNT,
    "WebAuthn.": NO_ACCOUNT,
    "FCL_ecdsa.": NO_ACCOUNT,
    "verifyNative": NO_ACCOUNT,
    "verifySolidity": NO_ACCOUNT,
    "P256.verify": NO_ACCOUNT,
    "P256.recovery": NO_ACCOUNT,
    "RSA.": NO_ACCOUNT,
    "0x05": NO_ACCOUNT,
    "0x06": NO_ACCOUNT,
    "0x07": NO_ACCOUNT,
    "0x08": NO_ACCOUNT,
    "0x0b": NO_ACCOUNT,
    "0x0c": NO_ACCOUNT,
    "0x0d": NO_ACCOUNT,
    "0x0e": NO_ACCOUNT,
    "0x0f": NO_ACCOUNT,
    "0x10": NO_ACCOUNT,
    "0x11": NO_ACCOUNT,
    "0x100": NO_ACCOUNT,
}

# The members of the signature checker libraries. One with ``ERC1271`` in its
# name skips the key recovery and only asks the signer contract.
_CHECKER_MEMBER = re.compile(r"(?<![\w$])(?:is|are)Valid(?P<middle>\w*?)Signatures?Now\w*")
# A call, with what it is made on when that is a plain name: ``f(``, ``name.f(``, or
# ``.f(`` after something else, such as a closing bracket. Call options, as in
# ``this.f{value: 1}(``, may stand before the arguments.
_CALL = re.compile(
    rf"(?<![\w$])(?:(?P<receiver>{IDENTIFIER})\s*\.\s*|(?P<dot>\.)\s*)?(?P<name>{IDENTIFIER})\s*"
    r"(?P<options>\{[^{}]*\}\s*)?\("
)
# Where a check of the other kind is: the name of its source and its 1-based line.
_Sink = tuple[str, int]
_NAME = re.compile(rf"(?<![\w$]){IDENTIFIER}")
# The call that runs another contract's code as this one, in Solidity or in assembly.
_DELEGATECALL = re.compile(r"(?<![\w$])delegatecall(?![\w$])")
# A name that stands first: not the member that follows a dot.
_FIRST_NAME = re.compile(rf"(?<![\w$.]){IDENTIFIER}")
_SPACE = re.compile(r"\s*")

# A signer written as a plain name: an identifier, or identifiers joined by dots.
_PATH = rf"{IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*"
_PATH_ONLY = re.compile(rf"\s*(?P<path>{_PATH})\s*")
# The member a contract is asked through: ``.isValidSignature(``, or a low-level call.
_ASK_MEMBER = re.compile(r"\.\s*(?P<method>isValidSignature|staticcall|call)\s*\(")
# A member of a signature checker library, as it is called.
_CHECKER_NAME = re.compile(r"(?<![\w$])(?:is|are)Valid\w*?Signatures?Now\w*\s*\(")
# A key recovery: ``ecrecover(``, ``ECDSA.recover(``, ``hash.tryRecover(``.
_RECOVERY = re.compile(r"(?<![\w$])(?:ecrecover|(?:try)?[rR]ecover\w*)\s*\(")
_COMPARED_AFTER = re.compile(rf"\s*[!=]=\s*(?P<path>{_PATH})(?![\w$])(?!\s*[.(\[])")
# The patterns below are matched from the start of text read backwards, so each
# is written back to front and costs no more than the text is long. A name is
# not plain when it follows a dot, even across a line break, as ``.maker`` does
# on the line after ``orders[i]``.
_BACK_NAME = r"[A-Za-z0-9_$]*[A-Za-z_$]"
_BACK_PATH = rf"{_BACK_NAME}(?:\s*\.\s*{_BACK_NAME})*"
# What stands just before a member: a dot, then a plain name or a cast of one.
_DOT_BEFORE = re.compile(r"\s*\.")
_RECEIVER_BEFORE = re.compile(rf"\s*\.\s*(?P<path>{_BACK_PATH})(?![\w$])(?!\s*\.)")
_CAST_BEFORE = re.compile(
    rf"\s*\.\s*\)\s*(?P<path>{_BACK_PATH})\s*\(\s*{_BACK_NAME}(?![\w$])(?!\s*\.)"
)
# ``name ==`` and ``name !=`` before a value, and ``name =``.
_COMPARED_BEFORE = re.compile(rf"\s*=[!=]\s*(?P<path>{_BACK_PATH})(?![\w$])(?!\s*[.\])])")
_ASSIGNED_BEFORE = re.compile(rf"\s*=\s*(?P<name>{_BACK_NAME})(?![\w$])(?!\s*\.)")
# The word before a name that is being declared: its type or where it is kept.
_DECLARED_BEFORE = re.compile(r"\s+(?P<word>[\w$.\[\]]*[A-Za-z_$])(?![\w$.\[\]])")
# ``(address name, ...) =`` before a value. Matched forwards, on a short text.
_TUPLE_BEFORE = re.compile(
    rf"\(\s*(?:address\s+(?:payable\s+)?)?(?P<name>{IDENTIFIER})\s*,[^()=;{{}}]*\)\s*=\s*\Z"
)
_COPIED = re.compile(rf"\s*(?P<path>{_PATH})\s*;")
# The left side of an assignment to several names at once: ``(a, bool b) = ...``.
_TUPLE_WRITE = re.compile(r"\((?P<items>[^()=;{}]*)\)\s*=(?!=)")
_NOT_A_TYPE = frozenset({"return", "else", "do", "emit", "delete", "new", "revert", "throw"})
# The names a signature checker library goes by when no source of the set declares it.
_CHECKER_LIBRARIES = frozenset(
    {"SignatureChecker", "SignatureCheckerUpgradeable", "SignatureCheckerLib"}
)
# How far before a recovery its comparison or assignment is looked for.
_LOOK_BACK_CHARS = 256
# How many names a local copy is followed through.
_MAX_COPY_STEPS = 4
# What one look at the characters before a name is charged to the scanning budget.
_LOOK_COST = 2 * _LOOK_BACK_CHARS
# How many names the value of a local is traced back through.
_MAX_DRAWN_NAMES = 16
# A function with more lines than this that reach one kind of check is not split.
_MAX_SPLIT_LINES = 64
# How many lines of functions are kept at once. Functions past that are not split.
_MAX_SITE_LINES = 100_000
# Reading signers costs at most this many characters of scanning for each
# character of source, plus a fixed part. Past that, signers are not read.
_SPLIT_SCAN_FACTOR = 8
_SPLIT_SCAN_FIXED = 1_000_000
# The same for reading which of two checks comes first (``scanner.check_order``).
_ORDER_SCAN_FACTOR = 8
_ORDER_SCAN_FIXED = 1_000_000
# A note is kept to this length, so the sentence on the order is left out of a
# note it would make longer. ``schemas.audit_schema.MAX_SIGNER_NOTE_CHARS`` is the same.
_MAX_NOTE_CHARS = 600

# The label a scan gives the builtin.
_ECRECOVER = "ecrecover"
_KEY_TEXT = "Recovers the signer of a secp256k1 signature"
# A key check made with arithmetic on a point (``scanner.point_arithmetic.COMBINES``):
# what the line does, and why it stands alone.
_EQUATION_TEXT = (
    "Checks an equation on a secp256k1 key with ecrecover, as a Schnorr signature or a "
    "proof made with that key is verified"
)
_EQUATION_ALONE = "only the holder of that key can pass this line"
_CONTRACT_TEXT = "Asks the signer contract through ERC-1271"
_OTHER_CHECK = {KEY: "an ERC-1271 check", CONTRACT: "a key recovery"}
_NO_OTHER_CHECK = {KEY: "no ERC-1271 check", CONTRACT: "no key recovery"}
_ALONE = {
    KEY: "a contract account cannot be the signer this line recovers",
    CONTRACT: "only a contract signer can pass this line",
}
# The kinds whose lines can name a signer.
_NAMING = (KEY, CONTRACT, EITHER)

_DIRECT: dict[str, tuple[str, str]] = {
    EITHER: (
        KEY_OR_CONTRACT,
        "The called code accepts a secp256k1 signature from a key holder, or asks a "
        "contract signer through ERC-1271.",
    ),
    CALLEE: (
        CALLEE_DECIDES,
        "Passes v, r and s to another contract, which decides how to check them. "
        "The three values hold one 65-byte signature.",
    ),
    ASKED: (
        CONTRACT_ONLY,
        "Asks the contract called to approve for itself, as ERC-4337 has an account and a "
        "paymaster do. Only a contract can answer: an address with no code cannot be this party.",
    ),
    NO_ACCOUNT: (
        NOT_APPLICABLE,
        "Works on a key, a proof or a number passed to it. No account is recovered or asked.",
    ),
    POINT: (
        NOT_APPLICABLE,
        "Calls ecrecover with a zero hash, which multiplies a secp256k1 point. Anyone can "
        "work that product out, so no signature is checked on this line.",
    ),
}
# How a line whose answer is direct is described when the deployed contract does not reach it.
_UNREACHED_DIRECT = {
    EITHER: "Calls a checker that accepts a key holder or a contract signer",
    CALLEE: "Passes v, r and s to another contract",
    ASKED: "Asks the contract called to approve for itself",
}
# Labels whose call is described in its own words: the note of the direct
# answer, then how the line is described when it is not reached.
_LABEL_WORDS: dict[str, tuple[str, str]] = {
    "validateUserOp": (
        "Asks the account contract to approve its own user operation (ERC-4337). Only a "
        "contract can answer: an address with no code cannot be this signer.",
        "Asks the account contract to approve its own user operation",
    ),
    "validatePaymasterUserOp": (
        "Asks the paymaster contract to approve paying for a user operation (ERC-4337). "
        "Only a contract can answer: an address with no code cannot be this party.",
        "Asks the paymaster contract to approve paying for a user operation",
    ),
    "validateSignatures": (
        "Passes the signatures of several user operations to an aggregator contract "
        "(ERC-4337), which decides how to check them.",
        "Passes the signatures of several user operations to an aggregator contract",
    ),
}
# What a note adds when the order of the two checks was read, after the function's name.
_ORDER_TEXT = {
    KEY_FIRST: (
        "tries the key first: the key recovery comes before the ERC-1271 check, and no test "
        "of an account's code comes before it."
    ),
    CODE_FIRST: "tests an account's code before the key recovery and the ERC-1271 check.",
}
# The answers that say a contract signer is accepted, which a fixed length takes back.
_ACCEPTING = (KEY_OR_CONTRACT, CONTRACT_ONLY)
# The kinds whose line hands a signature to a contract signer.
_HANDS_ON = (CONTRACT, EITHER)
_TOO_SHORT = "too short for a post-quantum signature"
# What a note adds for a fixed length, by how it was read. ``{length}`` is the length.
_FIXED_TEXT = {
    PACKED: (
        "The contract signer is handed a signature packed from the values of a secp256k1 "
        f"signature: {{length}} bytes, {_TOO_SHORT}."
    ),
    VALUES: (
        "The call passes the values of a secp256k1 signature in place of a signature, so a "
        f"contract signer is handed {{length}} bytes, {_TOO_SHORT}."
    ),
    REQUIRED: (
        "The function lets through only a signature of {length} bytes before this check, so "
        f"a contract signer is handed {{length}} bytes, {_TOO_SHORT}."
    ),
}
# The same for a key recovery beside such a check. ``{line}`` is the check's line.
_FIXED_BESIDE = (
    "The ERC-1271 check in the same function (line {line}) hands the contract signer "
    f"{{length}} bytes, {_TOO_SHORT}."
)
# What a key-only check would need before it could accept a contract signer
# (``scanner.key_check``): the sentence for what was read about the signer, the one
# for how the signature reaches the function, and what follows from the two.
# ``{where}`` is the function, ``{name}`` the signer or the table, ``{carried}`` the parameters.
_KEY_SIGNER_TEXT = {
    NAMED: (
        "{where} requires the recovered address to equal {name}, so the code names the "
        "signer it expects."
    ),
    FROM_SIGNATURE: (
        "{where} looks the recovered address up{table} and requires it to equal no name, so "
        "only the signature says who signed."
    ),
}
_KEY_FORM_TEXT = {
    BYTES: "{where} takes the signature as bytes ({carried}), which can be of any length.",
    FIXED_VALUES: (
        "{where} takes the signature as 32-byte values ({carried}), so a call to it cannot "
        "carry a longer signature."
    ),
}
_ASK = "To accept a contract signer, this check can ask {name} through ERC-1271"
_NO_ADDRESS = "there is no address to ask through ERC-1271"
_SIGNER_NOT_READ = "Whether the code names the signer it expects was not read."
_KEY_NEEDS = {
    (NAMED, BYTES): f"{_ASK} with the parameters the function already has.",
    (NAMED, FIXED_VALUES): (
        f"{_ASK}, but the function first needs a parameter that carries a signature of any length."
    ),
    (NAMED, NOT_READ): f"{_ASK}. How the signature reaches the function was not read.",
    (FROM_SIGNATURE, BYTES): (
        f"To accept a contract signer, a call first has to say who the signer is: {_NO_ADDRESS}. "
        "The bytes the function already takes could carry the signer's address."
    ),
    (FROM_SIGNATURE, FIXED_VALUES): (
        "To accept a contract signer, a call has to say who the signer is and carry a "
        "signature of any length. Neither fits in the parameters the function has."
    ),
    (FROM_SIGNATURE, NOT_READ): (
        f"To accept a contract signer, a call first has to say who the signer is: {_NO_ADDRESS}."
    ),
    (NOT_READ, BYTES): _SIGNER_NOT_READ,
    (NOT_READ, FIXED_VALUES): (
        "To accept a contract signer, the function needs a parameter that carries a "
        f"signature of any length. {_SIGNER_NOT_READ}"
    ),
}
# The call that would ask a named signer, in the code's own names: ``{name}`` is the
# signer, ``{hash}`` the hash the recovery is given and ``{signature}`` the parameter
# that holds the signature. OpenZeppelin's ``SignatureChecker.isValidSignatureNow``
# takes the signer's address, the hash and the signature as bytes, in that order.
_KEY_CALL = "SignatureChecker.isValidSignatureNow({name}, {hash}, {signature})"
_KEY_CALL_TEXT = (
    "With OpenZeppelin SignatureChecker, the recovery and its comparison with {name} "
    f"become one call: {_KEY_CALL}"
)
_KEY_CALL_STAND_IN = ", where {hash} stands for the hash the recovery is given now"
_KEY_CALL_PURE = (
    " The function is declared pure and has to become view, because the call can call the signer."
)
# What the hash is called in the call where the code gives it no name of its own.
_HASH_STAND_INS = ("digest", "hash", "messageHash")
_UNKNOWN_LABEL_NOTE = "This kind of finding has no signer answer."
_NO_FUNCTION_NOTE = "The function this line belongs to could not be determined."


@dataclass(frozen=True)
class SignerAnswer:
    """The answer for one finding.

    Attributes:
        support: One of ``SUPPORT_VALUES``.
        note: A few sentences that say what the answer rests on.
        order: For a line that accepts a key holder or a contract signer, which
            of the two is tried first: one of ``scanner.check_order.ORDER_VALUES``.
            ``NOT_READ`` for every other answer, and where no order was read.
        expected_signer: For a key recovery answered ``KEY_ONLY``, whether the
            code names the signer it expects: one of
            ``scanner.key_check.SIGNER_VALUES``. ``NOT_READ`` for every other answer.
        signature_form: For the same answers, how the signature reaches the
            function: one of ``scanner.key_check.FORM_VALUES``.
        key_note: What the two say, and what accepting a contract signer would
            need. Empty when neither was read.
        key_call: The call that would ask the named signer, in the code's own
            names. Empty unless the code names the signer, takes the signature
            as bytes and uses the recovered address for nothing else.
    """

    support: str
    note: str
    order: str = NOT_READ
    expected_signer: str = NOT_READ
    signature_form: str = NOT_READ
    key_note: str = ""
    key_call: str = ""


def line_kind(matched_pattern: str, prepared_line: str) -> str | None:
    """What the call behind a finding accepts, or ``None`` for a label not known here.

    ``prepared_line`` is the finding's line. It only matters for the signature
    checker libraries, whose ERC-1271-only members ask a contract and nothing else.
    """
    kind = LABEL_KINDS.get(matched_pattern)
    if kind == EITHER and matched_pattern in _CHECKER_LABELS:
        members = [match.group("middle") for match in _CHECKER_MEMBER.finditer(prepared_line)]
        if members and all("ERC1271" in middle for middle in members):
            return CONTRACT
    return kind


def assess_signer_support(
    prepared_source: str, findings: Sequence[tuple[int, str]]
) -> list[SignerAnswer]:
    """The signer answer for each finding of one prepared source, in the order given.

    Args:
        prepared_source: The source the findings are from, comments stripped and
            strings masked.
        findings: ``(0-based line index, matched_pattern)`` of each finding.
    """
    answers = _assess({"": prepared_source}, {"": findings}, None)
    assert answers is not None  # only a set can lack its entry contract
    return answers[""]


def assess_signer_support_in_set(
    prepared_sources: Mapping[str, str],
    findings: Mapping[str, Sequence[tuple[int, str]]],
    entry_contract: str,
) -> dict[str, list[SignerAnswer]] | None:
    """The signer answer for each finding of a set, seen from one deployed contract.

    Calls are followed across every source. The entry points are the external
    and public functions of ``entry_contract`` and of the contracts it inherits;
    a function of another contract in the set is reached only through a call.

    Args:
        prepared_sources: Source name to prepared source, for every source whose
            functions may be called.
        findings: Source name to ``(0-based line index, matched_pattern)`` of
            each of its findings. Every name is one of ``prepared_sources``.
        entry_contract: The name of the deployed contract.

    Returns:
        Source name to the answers for its findings, in the order given, or
        ``None`` when an answer needs the entry points and no source declares
        ``entry_contract``. A declared name is always an identifier, so a name
        that is not one is never found and never reaches a note.
    """
    return _assess(prepared_sources, findings, entry_contract)


def forwards_unknown_calls(prepared_sources: Mapping[str, str], entry_contract: str) -> bool:
    """Whether a deployed contract hands the calls it does not recognise to other code.

    True when a fallback function of ``entry_contract``, or of a contract it
    inherits, holds a ``delegatecall`` or reaches a function or modifier that
    holds one, with calls followed across every source as the signer answers
    follow them. Both ``fallback()`` and the unnamed ``function ()`` of old
    Solidity are fallback functions. A fallback that a nearer contract overrides
    is not looked at.

    Such a contract runs code that is not in its own sources: a proxy runs its
    implementation, and a contract built from modules runs whichever module a
    call selects. What its own sources hold then says little about which
    signature checks the address runs.

    A ``delegatecall`` in a named function only is not forwarding: a caller has
    to ask for that function. A ``call`` or ``staticcall`` in a fallback is not
    counted either, because the code it reaches runs as another contract.

    Args:
        prepared_sources: Source name to prepared source, for every source whose
            functions may be called.
        entry_contract: The name of the deployed contract.

    Returns:
        ``False`` also when no source declares ``entry_contract``. A set that
        holds no ``delegatecall`` at all is answered without reading its functions.
    """
    if not any(_DELEGATECALL.search(source) for source in prepared_sources.values()):
        return False
    units = _units(prepared_sources)
    functions = [function for unit in units.values() for function in unit.functions]
    entries = _deployed_entries(prepared_sources, functions, entry_contract)
    if entries is None:
        return False
    fallbacks = [index for index in entries if _is_fallback(functions[index])]
    if not fallbacks:
        return False
    reached = _Reach(units, functions).forward(fallbacks)
    for unit in units.values():
        for local, function in enumerate(unit.functions):
            if unit.first + local in reached and _DELEGATECALL.search(
                unit.source, function.body_start, function.body_end
            ):
                return True
    return False


def _is_fallback(function: FunctionScope) -> bool:
    """True for ``fallback()`` and for the unnamed ``function ()`` of old Solidity."""
    return function.kind == FALLBACK or (function.kind == FUNCTION and not function.name)


def _assess(
    sources: Mapping[str, str],
    findings: Mapping[str, Sequence[tuple[int, str]]],
    entry_contract: str | None,
) -> dict[str, list[SignerAnswer]] | None:
    kinds: dict[str, list[str | None]] = {}
    line_starts: dict[str, list[int]] = {}
    for name, found in findings.items():
        line_starts[name] = _line_starts(sources[name])
        kinds[name] = [
            line_kind(pattern, _line_text(sources[name], line_starts[name], line_index))
            for line_index, pattern in found
        ]
    # A file on its own has no known entry points for a library, so a call that
    # accepts either kind, or passes the signature on, keeps its direct answer
    # there. In a deployed contract's set such a line is first asked whether the
    # contract reaches it.
    placed: tuple[str, ...] = (KEY, CONTRACT)
    if entry_contract is not None:
        placed = (KEY, CONTRACT, EITHER, CALLEE, ASKED)
    units: dict[str, _Unit] | None = None
    equations: dict[str, set[int]] = {name: set() for name in findings}
    if any(_may_be_arithmetic(kinds[name], found) for name, found in findings.items()):
        # A key recovery is placed below, so the functions are read either way.
        units = _units(sources)
        for name, found in findings.items():
            equations[name] = _set_point_arithmetic(
                units[name], line_starts[name], found, kinds[name]
            )
    if not any(kind in placed for found in kinds.values() for kind in found):
        direct = {
            name: [
                _direct_answer(kind, pattern)
                for (_line, pattern), kind in zip(findings[name], found, strict=True)
            ]
            for name, found in kinds.items()
        }
        return _with_fixed_length(sources, findings, kinds, line_starts, direct, units)
    if units is None:
        units = _units(sources)
    functions = [function for unit in units.values() for function in unit.functions]
    if entry_contract is None:
        entries: list[int] | None = [
            index for index, function in enumerate(functions) if function.is_entry
        ]
        wording = _FILE_WORDING
    else:
        entries = _deployed_entries(sources, functions, entry_contract)
        wording = _set_wording(entry_contract)
    if entries is None:
        return None
    owners: dict[str, list[int | None]] = {}
    # Where each finding is written: its function, placed or not, and its line's start.
    holders: dict[str, list[tuple[int, int] | None]] = {}
    sinks: dict[str, dict[int, tuple[str, int]]] = {KEY: {}, CONTRACT: {}}
    marks: dict[int, dict[int, set[str]]] = {}
    checks: dict[int, list[tuple[int, bool, bool]]] = {}
    for name, found in findings.items():
        unit = units[name]
        owners[name] = []
        holders[name] = []
        for (line_index, pattern), kind in zip(found, kinds[name], strict=True):
            owner = None
            holder = None
            if kind in placed or kind in _NAMING:
                start, end = _line_span(sources[name], line_starts[name], line_index)
                local = function_index_at_line(unit.functions, unit.starts, start, end)
                if local is not None:
                    marks.setdefault(unit.first + local, {}).setdefault(line_index, set()).add(
                        str(kind)
                    )
                    holder = (unit.first + local, start)
                    if kind in placed:
                        owner = unit.first + local
                    if kind in sinks:
                        sinks[str(kind)].setdefault(unit.first + local, (name, line_index + 1))
                        written = sources[name].find(pattern, start, end)
                        checks.setdefault(unit.first + local, []).append(
                            (written if written >= 0 else start, kind == KEY, kind == CONTRACT)
                        )
            owners[name].append(owner)
            holders[name].append(holder)
    reach = _Reach(units, functions)
    paths = {kind: _Paths(reach, entries, sinks[_other(kind)]) for kind in (KEY, CONTRACT)}
    split = _Split(units, functions, reach, entries, marks, paths)
    orders = _check_orders(units, functions, reach, paths, checks)
    reached = paths[KEY].from_entries
    answers: dict[str, list[SignerAnswer]] = {}
    for name in findings:
        answers[name] = []
        for position, ((line_index, pattern), kind, owner) in enumerate(
            zip(findings[name], kinds[name], owners[name], strict=True)
        ):
            if kind not in (KEY, CONTRACT):
                if kind in placed and owner is not None and owner not in reached:
                    where = (
                        f"{_unreached_start(str(kind), pattern)} in {_describe(functions[owner])}"
                    )
                    answer = SignerAnswer(wording.unreached, f"{where}. {wording.unreached_text}")
                else:
                    answer = _direct_answer(kind, pattern)
            elif owner is None:
                answer = SignerAnswer(NOT_ASSESSED, _NO_FUNCTION_NOTE)
            else:
                words = _check_words(kind, position in equations[name])
                answer = _path_answer(kind, owner, name, functions, paths[kind], wording, words)
                if answer.support == KEY_OR_CONTRACT:
                    apart = split.alone(kind, owner, line_index)
                    if apart is not None:
                        answer = _apart_answer(kind, owner, functions, apart, words)
            answers[name].append(answer)
    answers = _with_fixed_length(sources, findings, kinds, line_starts, answers, units)
    answers = _with_key_checks(
        sources, findings, kinds, line_starts, equations, holders, functions, answers
    )
    return {
        name: [
            _with_order(answer, holder, orders, functions)
            for answer, holder in zip(found, holders[name], strict=True)
        ]
        for name, found in answers.items()
    }


def _with_key_checks(
    sources: Mapping[str, str],
    findings: Mapping[str, Sequence[tuple[int, str]]],
    kinds: Mapping[str, Sequence[str | None]],
    line_starts: Mapping[str, list[int]],
    equations: Mapping[str, set[int]],
    holders: Mapping[str, Sequence[tuple[int, int] | None]],
    functions: list[FunctionScope],
    answers: dict[str, list[SignerAnswer]],
) -> dict[str, list[SignerAnswer]]:
    """``answers`` with what each key-only recovery would need to accept a contract signer.

    Read by ``scanner.key_check`` for a key recovery answered ``KEY_ONLY``. A
    check made with arithmetic on a point recovers no signer and is left as it
    is, as is every other answer. One reader, and so one budget, serves the
    findings of one source.
    """
    marked: dict[str, list[SignerAnswer]] = {}
    for name, found in findings.items():
        reader: KeyCheckReader | None = None
        changed = list(answers[name])
        for position, (line_index, _pattern) in enumerate(found):
            answer = changed[position]
            holder = holders[name][position]
            if (
                kinds[name][position] != KEY
                or answer.support != KEY_ONLY
                or position in equations[name]
                or holder is None
            ):
                continue
            if reader is None:
                reader = KeyCheckReader(sources[name])
            scope = functions[holder[0]]
            check = reader.read(scope, *_line_span(sources[name], line_starts[name], line_index))
            if check.read:
                changed[position] = SignerAnswer(
                    answer.support,
                    answer.note,
                    answer.order,
                    check.signer,
                    check.form,
                    _key_note(check, scope),
                    _key_call(check),
                )
        marked[name] = changed
    return marked


def _key_call(check: KeyCheck) -> str:
    """The call that would ask the signer a key-only check names, or ``""`` for none.

    Written only where nothing has to be guessed: the code names the signer, the
    function takes the signature as bytes in one parameter, and the recovered
    address is used for nothing but its comparison. A name too long to quote
    whole leaves no call, since a cut name is not the code's own, and so does
    one name read for two of the three, which no code that compiles has. A
    hash that is not one name is given a stand-in, and the sentence says so.
    """
    if check.signer != NAMED or check.form != BYTES or not check.only_compared:
        return ""
    if len(check.carried_by) != 1:
        return ""
    name, signature = check.signer_name, check.carried_by[0]
    given = [name, signature] + ([check.hash_name] if check.hash_name else [])
    if any(not part or len(part) > MAX_NOTE_NAME_CHARS for part in given):
        return ""
    if len(set(given)) != len(given):
        return ""
    taken = {name, signature}
    stand_in = next(word for word in _HASH_STAND_INS if word not in taken)
    text = _KEY_CALL_TEXT.format(name=name, hash=check.hash_name or stand_in, signature=signature)
    if not check.hash_name:
        text += _KEY_CALL_STAND_IN.format(hash=stand_in)
    return text + "." + (_KEY_CALL_PURE if check.pure else "")


def _key_note(check: KeyCheck, scope: FunctionScope) -> str:
    """What was read about a key-only check, and what accepting a contract signer would need.

    The sentence on what it would need is always kept. The two before it are
    left out, the one on the signature first, when the note would be longer
    than a note may be.
    """
    where = _sentence_start(_describe(scope))
    name = _cut(check.signer_name)
    read: list[str] = []
    if check.signer in _KEY_SIGNER_TEXT:
        read.append(
            _KEY_SIGNER_TEXT[check.signer].format(
                where=where, name=name, table=f" in {name}" if name else ""
            )
        )
    if check.form in _KEY_FORM_TEXT:
        read.append(
            _KEY_FORM_TEXT[check.form].format(
                where="It" if read else where,
                carried=", ".join(_cut(carrier) for carrier in check.carried_by),
            )
        )
    needs = _KEY_NEEDS[(check.signer, check.form)].format(name=name)
    for kept in (read, read[:1], []):
        note = " ".join([*kept, needs])
        if len(note) <= _MAX_NOTE_CHARS:
            return note
    return needs


def _with_fixed_length(
    sources: Mapping[str, str],
    findings: Mapping[str, Sequence[tuple[int, str]]],
    kinds: Mapping[str, Sequence[str | None]],
    line_starts: Mapping[str, list[int]],
    answers: dict[str, list[SignerAnswer]],
    units: dict[str, _Unit] | None,
) -> dict[str, list[SignerAnswer]]:
    """``answers`` with ``CONTRACT_FIXED_LENGTH`` where a contract signer is handed one length.

    A line that asks a contract and is answered as accepting one is read by
    ``scanner.signature_length``. A key recovery answered ``KEY_OR_CONTRACT`` is
    changed with it when its own function has lines that ask a contract and
    every one of them hands on a signature of one length. The functions of the
    sources are found only when a line needs them, and then once.
    """
    kept: list[dict[str, _Unit]] = [units] if units is not None else []

    def unit_of(name: str) -> _Unit:
        if not kept:
            kept.append(_units(sources))
        return kept[0][name]

    marked: dict[str, list[SignerAnswer]] = {}
    for name, found in findings.items():
        given = answers[name]
        asking = [
            position
            for position, kind in enumerate(kinds[name])
            if kind in _HANDS_ON and given[position].support in _ACCEPTING
        ]
        if not asking:
            marked[name] = given
            continue
        source = sources[name]
        starts = line_starts[name]

        def function_of(start: int, end: int, name: str = name) -> int | None:
            unit = unit_of(name)
            return function_index_at_line(unit.functions, unit.starts, start, end)

        def body_at(start: int, end: int, name: str = name) -> tuple[int, int] | None:
            local = function_of(start, end, name)
            if local is None:
                return None
            function = unit_of(name).functions[local]
            return function.body_start, function.body_end

        reader = SignatureReader(source, body_at)
        fixed: dict[int, FixedSignature] = {}
        for position in asking:
            read = reader.fixed(*_line_span(source, starts, found[position][0]))
            if read is not None:
                fixed[position] = read
        changed = list(given)
        for position, read in fixed.items():
            changed[position] = _fixed_answer(
                given[position], _FIXED_TEXT[read.how].format(length=read.length)
            )
        if fixed:
            # Each function's lines that ask a contract, whatever they were answered.
            asked_in: dict[int, list[int]] = {}
            for position, kind in enumerate(kinds[name]):
                if kind in _HANDS_ON:
                    local = function_of(*_line_span(source, starts, found[position][0]))
                    if local is not None:
                        asked_in.setdefault(local, []).append(position)
            for position, kind in enumerate(kinds[name]):
                if kind != KEY or given[position].support != KEY_OR_CONTRACT:
                    continue
                local = function_of(*_line_span(source, starts, found[position][0]))
                beside = asked_in.get(local, []) if local is not None else []
                if beside and all(other in fixed for other in beside):
                    first = beside[0]
                    changed[position] = _fixed_answer(
                        given[position],
                        _FIXED_BESIDE.format(line=found[first][0] + 1, length=fixed[first].length),
                    )
        marked[name] = changed
    return marked


def _fixed_answer(answer: SignerAnswer, added: str) -> SignerAnswer:
    """``answer`` as ``CONTRACT_FIXED_LENGTH``, its note followed by ``added``.

    ``added`` stands alone when the two together are longer than a note may be.
    """
    note = f"{answer.note} {added}"
    return SignerAnswer(CONTRACT_FIXED_LENGTH, note if len(note) <= _MAX_NOTE_CHARS else added)


def _check_orders(
    units: Mapping[str, _Unit],
    functions: list[FunctionScope],
    reach: _Reach,
    paths: Mapping[str, _Paths],
    checks: Mapping[int, list[tuple[int, bool, bool]]],
) -> CheckOrders:
    """What reads which of two checks comes first, over the functions of ``units``.

    ``checks`` holds the key recoveries and ERC-1271 checks found in each
    function: where each is written, and which of the two it is.
    """
    ordered = sorted(units.values(), key=lambda unit: unit.first)
    firsts = [unit.first for unit in ordered]
    lines: dict[int, list[int]] = {}
    last_unit = [-1]

    def unit_of(index: int) -> _Unit:
        return ordered[bisect_right(firsts, index) - 1]

    def cost_of(index: int) -> int:
        # As for ``_Split``: turning to another source may build its bracket map again.
        unit = unit_of(index)
        function = functions[index]
        switch = 0 if unit.first == last_unit[0] else len(unit.source)
        last_unit[0] = unit.first
        return switch + function.body_end - function.start

    def body_of(index: int) -> tuple[str, int, int]:
        function = functions[index]
        return unit_of(index).source, function.body_start, function.body_end

    def line_start_of(index: int, offset: int) -> int:
        unit = unit_of(index)
        if unit.first not in lines:
            lines[unit.first] = _line_starts(unit.source)
        starts = lines[unit.first]
        return starts[bisect_right(starts, offset) - 1]

    def calls_of(index: int) -> Iterable[tuple[int, list[int]]]:
        unit = unit_of(index)
        for offset, call in reach.written_in(unit, index - unit.first):
            yield offset, list(reach.targets(call))

    return CheckOrders(
        Reading(
            cost_of=cost_of,
            body_of=body_of,
            line_start_of=line_start_of,
            calls_of=calls_of,
            finds_of=lambda index: checks.get(index, ()),
            leads_to_key=paths[CONTRACT].reaches_other,
            leads_to_contract=paths[KEY].reaches_other,
        ),
        _ORDER_SCAN_FIXED + _ORDER_SCAN_FACTOR * sum(len(unit.source) for unit in ordered),
    )


def _with_order(
    answer: SignerAnswer,
    holder: tuple[int, int] | None,
    orders: CheckOrders,
    functions: list[FunctionScope],
) -> SignerAnswer:
    """``answer`` with the order of its two checks, when it accepts either and an order is read.

    ``holder`` is the function the finding is written in and the offset its line starts at.
    """
    if answer.support != KEY_OR_CONTRACT or holder is None:
        return answer
    placed = orders.of_line(*holder)
    if placed is None:
        return answer
    where = _sentence_start(_describe(functions[placed.function]))
    note = f"{answer.note} {where} {_ORDER_TEXT[placed.order]}"
    return SignerAnswer(
        answer.support, note if len(note) <= _MAX_NOTE_CHARS else answer.note, placed.order
    )


def _may_be_arithmetic(kinds: Sequence[str | None], found: Sequence[tuple[int, str]]) -> bool:
    """Whether a source has a finding that ``_set_point_arithmetic`` looks at."""
    return any(
        kind == KEY and pattern == _ECRECOVER
        for kind, (_line, pattern) in zip(kinds, found, strict=True)
    )


def _set_point_arithmetic(
    unit: _Unit,
    line_starts: list[int],
    found: Sequence[tuple[int, str]],
    kinds: list[str | None],
) -> set[int]:
    """Read each ``ecrecover`` finding for arithmetic on a point.

    The kind of a finding that only multiplies a point is changed to ``POINT``.
    One that checks a combination with the generator stays a key check, and its
    position among ``found`` is returned so that its note says what it does.

    The writes of a function are read once, for the first of its findings, and
    only in a source that holds the word ``mulmod`` at all.
    """
    equations: set[int] = set()
    follow_names = "mulmod" in unit.source
    writes: dict[int, FunctionWrites] = {}
    for position, (line_index, pattern) in enumerate(found):
        if kinds[position] != KEY or pattern != _ECRECOVER:
            continue
        start, end = _line_span(unit.source, line_starts, line_index)
        local = function_index_at_line(unit.functions, unit.starts, start, end)
        written: FunctionWrites | None = None
        if follow_names and local is not None:
            if local not in writes:
                function = unit.functions[local]
                writes[local] = FunctionWrites(unit.source, function.body_start, function.body_end)
            written = writes[local]
        arithmetic = point_arithmetic(unit.source, start, end, written)
        if arithmetic == MULTIPLIES:
            kinds[position] = POINT
        elif arithmetic == COMBINES:
            equations.add(position)
    return equations


@dataclass(frozen=True)
class _Unit:
    """The functions of one source and where they sit among those of the whole set.

    Attributes:
        source: The prepared source.
        functions: Its functions, in source order.
        starts: The ``start`` of each of them.
        first: The index of its first function among the functions of every source.
    """

    source: str
    functions: list[FunctionScope]
    starts: list[int]
    first: int


def _units(sources: Mapping[str, str]) -> dict[str, _Unit]:
    """The functions of each source, the sources taken in name order."""
    units: dict[str, _Unit] = {}
    first = 0
    for name in sorted(sources):
        functions = find_functions(sources[name])
        units[name] = _Unit(sources[name], functions, [f.start for f in functions], first)
        first += len(functions)
    return units


@dataclass(frozen=True)
class _Wording:
    """The parts of a note that differ between one file and a deployed contract's set.

    Attributes:
        every: How "every entry point that reaches this line" is said.
        unreached: The answer for a check no entry point reaches.
        unreached_text: The sentence that goes with it.
        reach_first: Whether a check no entry point reaches gets that answer even
            when its own function holds or reaches a check of the other kind.
    """

    every: str
    unreached: str
    unreached_text: str
    reach_first: bool


_FILE_WORDING = _Wording(
    every="Every external or public function in this file that reaches this line",
    unreached=CALLERS_UNKNOWN,
    unreached_text=(
        "No external or public function of a contract in this file reaches it, so what "
        "its callers accept is not known."
    ),
    reach_first=False,
)


def _set_wording(entry_contract: str) -> _Wording:
    name = _cut(entry_contract)
    return _Wording(
        every=f"Every external or public function of {name} that reaches this line",
        unreached=NOT_REACHED,
        unreached_text=(
            f"No external or public function of {name}, or of a contract it inherits, reaches it."
        ),
        reach_first=True,
    )


def _deployed_entries(
    sources: Mapping[str, str], functions: list[FunctionScope], entry_contract: str
) -> list[int] | None:
    """The entry points of a deployed contract, nearest contract first.

    These are the exposed functions of ``entry_contract`` and of every contract
    it inherits, by name. A function is left out when a contract nearer the
    deployed one defines a function of the same name and parameter types, which
    overrides it. ``None`` when no source declares ``entry_contract``.
    """
    bases: dict[str, list[str]] = {}
    for name in sorted(sources):
        for container in find_containers(sources[name]):
            bases.setdefault(container.name, []).extend(container.bases)
    if entry_contract not in bases:
        return None
    depth = {entry_contract: 0}
    queue = [entry_contract]
    position = 0
    while position < len(queue):
        current = queue[position]
        position += 1
        for base in bases.get(current, ()):
            if base not in depth:
                depth[base] = depth[current] + 1
                queue.append(base)
    candidates: list[tuple[int, int]] = []
    nearest: dict[tuple[str, str, tuple[str, ...]], int] = {}
    for index, function in enumerate(functions):
        level = depth.get(function.container_name) if function.container_name else None
        if level is None or not function.is_exposed:
            continue
        if not function.is_entry and function.container_name != entry_contract:
            # A library is an entry point only when it is the deployed code itself.
            continue
        candidates.append((level, index))
        key = (function.kind, function.name, function.parameter_types)
        nearest[key] = min(level, nearest.get(key, level))
    entries: list[int] = []
    for level, index in sorted(candidates):
        function = functions[index]
        key = (function.kind, function.name, function.parameter_types)
        if function.kind == CONSTRUCTOR or level == nearest[key]:
            entries.append(index)
    return entries


def _other(kind: str) -> str:
    return CONTRACT if kind == KEY else KEY


def _direct_answer(kind: str | None, pattern: str) -> SignerAnswer:
    """The answer for a finding that needs no look at the functions around it.

    ``kind`` decides the answer. ``pattern`` only chooses the words of the note,
    for a label that has its own.
    """
    if kind is None or kind not in _DIRECT:
        return SignerAnswer(NOT_ASSESSED, _UNKNOWN_LABEL_NOTE)
    support, note = _DIRECT[kind]
    if pattern in _LABEL_WORDS:
        note = _LABEL_WORDS[pattern][0]
    return SignerAnswer(support, note)


def _unreached_start(kind: str, pattern: str) -> str:
    """How a line with a direct answer is described when it is not reached."""
    if pattern in _LABEL_WORDS:
        return _LABEL_WORDS[pattern][1]
    return _UNREACHED_DIRECT[kind]


def _path_answer(
    kind: str,
    owner: int,
    source_name: str,
    functions: list[FunctionScope],
    paths: _Paths,
    wording: _Wording,
    words: tuple[str, str],
) -> SignerAnswer:
    """The answer for a key recovery or an ERC-1271 check inside function ``owner``.

    ``words`` is how the check is described and why it stands alone (``_check_words``).
    """
    text, stands_alone = words
    other = _OTHER_CHECK[kind]
    scope = functions[owner]
    unreached = SignerAnswer(
        wording.unreached, f"{text} in {_describe(scope)}. {wording.unreached_text}"
    )
    if wording.reach_first and owner not in paths.from_entries:
        return unreached
    other_sink = paths.reaches_other.get(owner)
    if other_sink is not None:
        other_source, other_line = other_sink
        verb = "holds" if owner in paths.other_sinks else "reaches"
        where = f"(line {other_line})" if other_source == source_name else "in another source"
        return SignerAnswer(
            KEY_OR_CONTRACT,
            f"{text}. {_sentence_start(_describe(scope))} also {verb} {other} {where}.",
        )
    entry = paths.from_entries_without_other.get(owner)
    if entry is not None:
        alone = KEY_ONLY if kind == KEY else CONTRACT_ONLY
        return SignerAnswer(
            alone,
            f"{text}. {_sentence_start(_describe(functions[entry]))} reaches this line and "
            f"{_NO_OTHER_CHECK[kind]}: {stands_alone}.",
        )
    if owner in paths.from_entries:
        return SignerAnswer(KEY_OR_CONTRACT, f"{text}. {wording.every} also reaches {other}.")
    return unreached


def _check_words(kind: str, equation: bool) -> tuple[str, str]:
    """How a key or contract check is described, and why it stands alone.

    ``equation`` is true for a key check made with arithmetic on a point, which
    recovers no signer.
    """
    if kind == KEY and equation:
        return _EQUATION_TEXT, _EQUATION_ALONE
    return (_KEY_TEXT if kind == KEY else _CONTRACT_TEXT), _ALONE[kind]


def _apart_answer(
    kind: str,
    owner: int,
    functions: list[FunctionScope],
    apart: _Apart,
    words: tuple[str, str],
) -> SignerAnswer:
    """The answer for a check that stands alone because the other kind is for another signer."""
    text, stands_alone = words
    where = _sentence_start(_describe(functions[apart.function]))
    verb = "has this check" if apart.function == owner else "reaches this line"
    return SignerAnswer(
        KEY_ONLY if kind == KEY else CONTRACT_ONLY,
        f"{text}. {where} {verb} for {_cut(apart.here)} and {_OTHER_CHECK[kind]} for "
        f"{_cut(apart.there)}, so the two are about different signers: {stands_alone}.",
    )


def _sentence_start(text: str) -> str:
    """``text`` with its first letter in upper case and the rest as it is."""
    return text[:1].upper() + text[1:]


def _cut(name: str) -> str:
    """``name``, cut when it is too long to quote whole in a note."""
    return name if len(name) <= MAX_NOTE_NAME_CHARS else name[:MAX_NOTE_NAME_CHARS] + "..."


def _describe(scope: FunctionScope) -> str:
    """A short name for a function, as used in a note."""
    if scope.kind == CONSTRUCTOR:
        return "the constructor"
    if scope.kind == RECEIVE:
        return "the receive function"
    if scope.kind == FALLBACK or not scope.name:
        return "the fallback function"
    name = _cut(scope.name)
    if scope.kind == MODIFIER:
        return f"modifier {name}"
    if scope.container == LIBRARY:
        return f"library function {name}"
    if scope.container == FILE_LEVEL:
        return f"file-level function {name}"
    return f"function {name}"


# A call is followed to the functions it can mean, by where it is written:
#   ("file", name)        a file-level function
#   ("contract", name)    a function of any contract
#   ("library", name)     a function of any library
#   ("in", owner, name)   a function of the contract or library called ``owner``
#   ("modifier", name)    a modifier
_Target = tuple[str, ...]
# A call as written: what it can mean, how many arguments it has (``ANY_COUNT``
# when they cannot be counted), and whether what it is written on may be passed
# as one more argument, as ``using L for T`` does.
_Call = tuple[_Target, int, bool]
ANY_COUNT = -1


class _Reach:
    """Calls between the functions of the sources, matched by name.

    A function calls a name when the name is followed by ``(`` in its body, or
    when its header names a modifier. What the name can mean depends on how the
    call is written:

    * ``f(...)`` and ``this.f(...)``: a function of a contract when the caller is
      in a contract, a function of the caller's own library when it is in a
      library, and a file-level function either way.
    * ``super.f(...)``: a function of a contract.
    * ``Name.f(...)``, where a contract or library called ``Name`` is in the
      sources: a function of ``Name``.
    * ``value.f(...)`` on anything else: a function of a library or a file-level
      function, as ``using L for T`` attaches. It is not followed into a
      contract, because that is how a call to another contract is written.

    Among the functions a name can mean, a call reaches those with as many
    parameters as it has arguments. A call written on a value also reaches a
    library or file-level function with one parameter more, which is how
    ``using L for T`` passes the value. Arguments named in braces count as
    their names. A call whose arguments cannot be counted reaches every
    function of the name.
    """

    def __init__(self, units: Mapping[str, _Unit], functions: list[FunctionScope]) -> None:
        self._functions = functions
        self._by_name: dict[_Target, list[int]] = {}
        self._by_count: dict[tuple[_Target, int], list[int]] = {}
        owners: set[str] = set()
        modifiers: set[str] = set()
        names: set[str] = set()
        self.owners = owners
        self._modifiers = modifiers
        self._names = names
        for index, function in enumerate(functions):
            if not function.name:
                continue
            if function.container_name:
                owners.add(function.container_name)
            if function.kind == MODIFIER:
                modifiers.add(function.name)
            else:
                names.add(function.name)
            count = len(function.parameter_types)
            for target in self._targets_of(function):
                self._by_name.setdefault(target, []).append(index)
                self._by_count.setdefault((target, count), []).append(index)
        self.calls: list[set[_Call]] = [set() for _ in functions]
        for unit in units.values():
            self._read_calls(unit)
            if modifiers:
                self._read_modifiers(unit)
        self.callers: dict[_Call, list[int]] = {}
        for index, calls in enumerate(self.calls):
            for call in calls:
                self.callers.setdefault(call, []).append(index)

    @staticmethod
    def _targets_of(function: FunctionScope) -> list[_Target]:
        """The ways a call can be written that reach ``function``."""
        if function.kind == MODIFIER:
            return [("modifier", function.name)]
        targets: list[_Target] = []
        if function.container == FILE_LEVEL:
            targets.append(("file", function.name))
        elif function.container == LIBRARY:
            targets.append(("library", function.name))
        else:
            targets.append(("contract", function.name))
        if function.container_name:
            targets.append(("in", function.container_name, function.name))
        return targets

    def _read_calls(self, unit: _Unit) -> None:
        for call in _CALL.finditer(unit.source):
            local = bisect_right(unit.starts, call.start()) - 1
            if local >= 0:
                self.calls[unit.first + local].update(self._meant(unit, local, call))

    def _meant(self, unit: _Unit, local: int, call: re.Match[str]) -> tuple[_Call, ...]:
        """What one call written in function ``local`` of ``unit`` can mean; empty when nothing."""
        name = call.group("name")
        if name not in self._names:
            return ()
        caller = unit.functions[local]
        if not caller.body_start < call.start() < caller.body_end:
            return ()
        receiver = call.group("receiver")
        if call.group("options") and receiver != "this":
            # Options are written only on a call to a contract, and the one
            # contract this reads into is the caller's own.
            return ()
        count = _argument_count(unit.source, bracket_map(unit.source), call.end() - 1)
        on_a_value = False
        targets: tuple[_Target, ...]
        if receiver == "super":
            targets = (("contract", name),)
        elif receiver in self.owners:
            targets = (("in", str(receiver), name),)
        elif receiver is not None and receiver != "this" or call.group("dot"):
            targets = (("library", name), ("file", name))
            on_a_value = True
        elif caller.container == LIBRARY:
            targets = (("in", caller.container_name, name), ("file", name))
        elif caller.container == FILE_LEVEL:
            targets = (("file", name),)
        else:
            targets = (("contract", name), ("file", name))
        return tuple((target, count, on_a_value) for target in targets)

    def _read_modifiers(self, unit: _Unit) -> None:
        for local, function in enumerate(unit.functions):
            self.calls[unit.first + local].update(call for _, call in self._named(unit, function))

    def _named(self, unit: _Unit, function: FunctionScope) -> Iterable[tuple[int, _Call]]:
        """Each modifier the header of ``function`` names, with where it is written."""
        if function.kind == MODIFIER or not self._modifiers:
            return
        for name in _NAME.finditer(unit.source, function.header_start, function.body_start):
            if name.group() in self._modifiers:
                yield name.start(), (("modifier", name.group()), ANY_COUNT, False)

    def written_in(self, unit: _Unit, local: int) -> Iterable[tuple[int, _Call]]:
        """Each call function ``local`` of ``unit`` makes, with the offset it is written at.

        Together these are the calls of ``self.calls`` for the function.
        """
        function = unit.functions[local]
        yield from self._named(unit, function)
        for call in _CALL.finditer(unit.source, function.body_start, function.body_end):
            if bisect_right(unit.starts, call.start()) - 1 != local:
                continue
            for meant in self._meant(unit, local, call):
                yield call.start(), meant

    def targets(self, call: _Call) -> Iterable[int]:
        """The functions one call reaches."""
        target, count, on_a_value = call
        if count == ANY_COUNT:
            yield from self._by_name.get(target, ())
            return
        yield from self._by_count.get((target, count), ())
        if on_a_value:
            yield from self._by_count.get((target, count + 1), ())

    def callees(self, index: int) -> list[int]:
        """The functions that function ``index`` calls, in order."""
        return sorted({found for call in self.calls[index] for found in self.targets(call)})

    def forward(self, seeds: Iterable[int]) -> dict[int, int]:
        """Function index -> the seed it is reached from, for every function reached.

        Seeds are taken in the order given, so the seed recorded for a function
        is the earliest one that reaches it in the fewest calls.
        """
        return self._walk(seeds, self._called_by)

    def backward(self, seeds: Mapping[int, _Sink]) -> dict[int, _Sink]:
        """Function index -> the value of a seed it reaches, for each function that reaches one."""
        origins = self._walk(seeds, self._callers_of)
        return {index: seeds[origin] for index, origin in origins.items()}

    def _called_by(self, index: int, seen: set[_Call]) -> Iterable[int]:
        for call in sorted(self.calls[index]):
            if call in seen:
                continue
            seen.add(call)
            yield from self.targets(call)

    def _callers_of(self, index: int, seen: set[_Call]) -> Iterable[int]:
        function = self._functions[index]
        if not function.name:
            return
        count = len(function.parameter_types)
        for target in self._targets_of(function):
            for call in (
                (target, ANY_COUNT, False),
                (target, ANY_COUNT, True),
                (target, count, False),
                (target, count, True),
                (target, count - 1, True),
            ):
                if call not in seen:
                    seen.add(call)
                    yield from self.callers.get(call, ())

    @staticmethod
    def _walk(
        seeds: Iterable[int], step: Callable[[int, set[_Call]], Iterable[int]]
    ) -> dict[int, int]:
        origin: dict[int, int] = {}
        queue: list[int] = []
        for seed in seeds:
            if seed not in origin:
                origin[seed] = seed
                queue.append(seed)
        seen: set[_Call] = set()
        position = 0
        while position < len(queue):
            index = queue[position]
            position += 1
            for neighbour in step(index, seen):
                if neighbour not in origin:
                    origin[neighbour] = origin[index]
                    queue.append(neighbour)
        return origin


def _argument_count(source: str, brackets: BracketMap, open_index: int) -> int:
    """How many arguments the call opened at ``open_index`` has, or ``ANY_COUNT``.

    Arguments named in braces, as in ``f({a: 1, b: 2})``, count as their names.
    The count is not known when the bracket never closes, or when the braces
    are followed by more text inside the call.
    """
    spans = brackets.argument_spans(open_index)
    if spans is None:
        return ANY_COUNT
    count = _listed(source, spans)
    if count != 1:
        return count
    start, end = spans[0]
    first = _after_space(source, start, end)
    if source[first] != "{":
        return 1
    close_index = brackets.close_of(first)
    names = brackets.argument_spans(first)
    if close_index is None or names is None:
        return ANY_COUNT
    if _after_space(source, close_index + 1, end) != end:
        return ANY_COUNT
    return _listed(source, names)


def _listed(source: str, spans: list[tuple[int, int]]) -> int:
    """How many items a bracket holds: none when its one span is blank."""
    if len(spans) > 1:
        return len(spans)
    start, end = spans[0]
    return 0 if _after_space(source, start, end) == end else 1


def _after_space(source: str, start: int, end: int) -> int:
    """The first offset from ``start`` that is not white space, or ``end``."""
    space = _SPACE.match(source, start, end)
    return space.end() if space else start


class _Paths:
    """What the entry points reach, seen from one kind of check.

    Attributes:
        other_sinks: Function index -> source and line of the first check of the
            other kind that the function holds.
        reaches_other: Function index -> source and line of a check of the other
            kind that the function holds or reaches through calls.
        from_entries: Function index -> an entry point that reaches it.
        from_entries_without_other: The same, counting only the entry points
            that reach no check of the other kind.
    """

    def __init__(self, reach: _Reach, entries: list[int], other_sinks: dict[int, _Sink]) -> None:
        self.other_sinks = other_sinks
        self.reaches_other = reach.backward(other_sinks)
        self.from_entries = reach.forward(entries)
        self.from_entries_without_other = reach.forward(
            index for index in entries if index not in self.reaches_other
        )


@dataclass(frozen=True)
class _Apart:
    """Why a check stands alone beside a check of the other kind.

    Attributes:
        function: The function whose lines name two different signers.
        here: The signer named on the line that is, or leads to, the check.
        there: The signer named on the line of the other kind.
    """

    function: int
    here: str
    there: str


@dataclass(frozen=True)
class _Signer:
    """The signer one line names.

    Attributes:
        name: The name as written, with local copies followed.
        drawn_from: The names the value of its first name is worked out from,
            when that is a local of the function: ``lookup`` and ``order`` for
            ``address who = lookup(order);``.
    """

    name: str
    drawn_from: frozenset[str]

    @property
    def first(self) -> str:
        return self.name.partition(".")[0]

    def differs_from(self, other: _Signer) -> bool:
        """Whether the two are taken to be two signers.

        Not when they have one name, and not when the value of one is worked
        out from the other, which may then be the same account.
        """
        if self.name == other.name:
            return False
        return self.first not in other.drawn_from and other.first not in self.drawn_from


@dataclass(frozen=True)
class _Write:
    """How a function writes to one name.

    Attributes:
        kept: Whether the name keeps one value: never assigned, or declared
            once with its value, and none of its fields written.
        value_at: The offset after the ``=`` of that one declaration, if any.
        plain: Whether the declaration is ``T name = ...`` and not a tuple.
    """

    kept: bool
    value_at: int | None = None
    plain: bool = False


_NOT_KEPT = _Write(False)


@dataclass
class _Site:
    """One line of a function: the functions its calls reach and the checks found on it."""

    targets: set[int]
    finds: set[str]


class _Split:
    """Which checks stand alone because the other kind beside them is for another signer.

    A function that reaches a key recovery and an ERC-1271 check may hold two
    alternatives for one signer, or two checks of two parties. The signer of a
    line is read only where the line is a finding and names it as a plain name
    (``_recovered_for``, ``_asked``, ``_checker_signer``).

    Two lines of one function are apart when both signers are read and are
    different names (``_Signer.differs_from``). A name is read as written,
    after a local copy such as ``address x = y;`` is followed. It is not read
    when the function assigns to it more than once, assigns to a parameter or
    a state variable of that name, or writes to one of its fields, because it
    may then stand for two accounts. Two names are not different signers when
    the value of one is worked out from the other, as in
    ``address wallet = wallets[owner];``.

    A check of one kind stands alone when an entry point reaches it through
    functions in which every line that reaches the other kind is apart from the
    line on the way to the check. A line whose own calls reach the other kind
    by another function than the one on the way is never apart. With no signer
    read, this is exactly the rule of ``_Paths``: an entry point that reaches
    no check of the other kind.

    Everything is worked out on first use, and only for functions that reach
    both kinds. The scanning is bounded by a budget in characters; past it,
    signers are not read. A name is looked for in at most ``_LOOK_BACK_CHARS``
    characters before the call it belongs to.
    """

    def __init__(
        self,
        units: Mapping[str, _Unit],
        functions: list[FunctionScope],
        reach: _Reach,
        entries: list[int],
        marks: Mapping[int, Mapping[int, set[str]]],
        paths: Mapping[str, _Paths],
    ) -> None:
        self._functions = functions
        self._reach = reach
        self._entries = entries
        self._marks = marks
        # Kind -> the functions that hold or reach a check of that kind.
        self._reaching = {kind: paths[_other(kind)].reaches_other for kind in (KEY, CONTRACT)}
        self._units = sorted(units.values(), key=lambda unit: unit.first)
        self._firsts = [unit.first for unit in self._units]
        self._budget = _SPLIT_SCAN_FIXED + _SPLIT_SCAN_FACTOR * sum(
            len(unit.source) for unit in self._units
        )
        self._lines: dict[int, list[int]] = {}
        self._sites: dict[int, dict[int, _Site] | None] = {}
        self._signers: dict[tuple[int, int], _Signer | None] = {}
        self._writes: dict[tuple[int, str], _Write] = {}
        self._others: dict[tuple[int, str], list[tuple[int, _Signer | None]] | None] = {}
        self._clean: dict[str, dict[int, _Apart | None]] = {}
        self._site_lines = 0
        self._last_unit = -1

    def alone(self, kind: str, owner: int, line_index: int) -> _Apart | None:
        """What sets the check of ``kind`` on a line of ``owner`` apart, or ``None``.

        ``None`` when some function on every way to the line mixes it with a
        check of the other kind for the same signer, or for one that is not read.
        """
        reached = self._clean_reach(kind)
        if owner not in reached:
            return None
        carried = reached[owner]
        if owner not in self._reaching[_other(kind)]:
            return carried
        sites = self._sites_of(owner)
        site = sites.get(line_index) if sites is not None else None
        if site is None or self._reaches(site, _other(kind)):
            return None
        fits, apart = self._apart(owner, line_index, kind)
        if not fits:
            return None
        return carried or apart

    def _unit_of(self, index: int) -> _Unit:
        return self._units[bisect_right(self._firsts, index) - 1]

    def _spend(self, cost: int) -> bool:
        """Take ``cost`` characters of scanning from the budget; ``False`` when it is used up."""
        if cost > self._budget:
            self._budget = 0
            return False
        self._budget -= cost
        return True

    def _line_starts_of(self, unit: _Unit) -> list[int]:
        if unit.first not in self._lines:
            self._lines[unit.first] = _line_starts(unit.source)
        return self._lines[unit.first]

    def _switch_cost(self, unit: _Unit) -> int:
        """What turning to ``unit`` costs: its length, when the last work was in another source.

        The bracket map of a source is kept for a few sources only, so going
        back and forth between many of them builds it again each time.
        """
        if unit.first == self._last_unit:
            return 0
        self._last_unit = unit.first
        return len(unit.source)

    def _sites_of(self, index: int) -> dict[int, _Site] | None:
        """Line index -> what is on that line of function ``index``.

        Only calls that lead to a check of either kind are kept. ``None`` past
        the budget, and once ``_MAX_SITE_LINES`` lines are held.
        """
        if index in self._sites:
            return self._sites[index]
        unit = self._unit_of(index)
        function = self._functions[index]
        sites: dict[int, _Site] | None = None
        if self._spend(self._switch_cost(unit) + function.body_end - function.start):
            sites = {}
            starts = self._line_starts_of(unit)
            for offset, call in self._reach.written_in(unit, index - unit.first):
                targets = [
                    target
                    for target in self._reach.targets(call)
                    if target in self._reaching[KEY] or target in self._reaching[CONTRACT]
                ]
                if targets:
                    line = bisect_right(starts, offset) - 1
                    sites.setdefault(line, _Site(set(), set())).targets.update(targets)
            for line, kinds in self._marks.get(index, {}).items():
                sites.setdefault(line, _Site(set(), set())).finds.update(kinds)
            self._site_lines += len(sites)
            if self._site_lines > _MAX_SITE_LINES:
                sites = None
        self._sites[index] = sites
        return sites

    def _reaches(self, site: _Site, kind: str) -> bool:
        reaching = self._reaching[kind]
        return kind in site.finds or any(target in reaching for target in site.targets)

    def _others_of(self, index: int, kind: str) -> list[tuple[int, _Signer | None]] | None:
        """The lines of function ``index`` that reach the kind other than ``kind``.

        Each with the signer it names, or ``None`` when that cannot be read.
        ``None`` for the whole when there are more than ``_MAX_SPLIT_LINES``.
        """
        key = (index, kind)
        if key not in self._others:
            sites = self._sites_of(index) or {}
            lines = [line for line in sorted(sites) if self._reaches(sites[line], _other(kind))]
            self._others[key] = (
                None
                if len(lines) > _MAX_SPLIT_LINES
                else [(line, self._signer(index, line)) for line in lines]
            )
        return self._others[key]

    def _apart(self, index: int, line: int, kind: str) -> tuple[bool, _Apart | None]:
        """Whether ``line`` is apart from every other line of ``index`` that reaches the other kind.

        The second value says which two signers set it apart; ``None`` when no
        other line reaches the other kind, so nothing had to.
        """
        others = self._others_of(index, kind)
        if others is None:
            return False, None
        rest = [signer for other, signer in others if other != line]
        if not rest:
            return True, None
        here = self._signer(index, line)
        if here is None:
            return False, None
        for there in rest:
            if there is None or not here.differs_from(there):
                return False, None
        assert rest[0] is not None  # every other line names a signer
        return True, _Apart(index, here.name, rest[0].name)

    def _clean_reach(self, kind: str) -> dict[int, _Apart | None]:
        """Function -> what set a line apart on a way to it from an entry point.

        A function is here when an entry point reaches it through lines that
        are each apart from the other kind. The value is ``None`` when no line
        on the way had another line to be apart from.
        """
        if kind in self._clean:
            return self._clean[kind]
        mixing = self._reaching[_other(kind)]
        reached: dict[int, _Apart | None] = {}
        queue: list[int] = []
        for entry in self._entries:
            if entry not in reached:
                reached[entry] = None
                queue.append(entry)
        position = 0
        while position < len(queue):
            index = queue[position]
            position += 1
            carried = reached[index]
            if index not in mixing:
                for target in self._reach.callees(index):
                    if target not in reached:
                        reached[target] = carried
                        queue.append(target)
                continue
            sites = self._sites_of(index) or {}
            for line in sorted(sites):
                site = sites[line]
                if not site.targets or _other(kind) in site.finds:
                    continue
                mixed = [target for target in sorted(site.targets) if target in mixing]
                if len(mixed) > 1:
                    continue
                fits, apart = self._apart(index, line, kind)
                if not fits:
                    continue
                for target in mixed or sorted(site.targets):
                    if target not in reached:
                        reached[target] = carried or apart
                        queue.append(target)
        self._clean[kind] = reached
        return reached

    def _signer(self, index: int, line: int) -> _Signer | None:
        """The signer the finding on ``line`` of function ``index`` names, copies followed."""
        key = (index, line)
        if key not in self._signers:
            self._signers[key] = self._read_signer(index, line)
        return self._signers[key]

    def _read_signer(self, index: int, line: int) -> _Signer | None:
        sites = self._sites_of(index)
        site = sites.get(line) if sites is not None else None
        if site is None or len(site.finds) != 1:
            return None
        unit = self._unit_of(index)
        function = self._functions[index]
        start, end = _line_span(unit.source, self._line_starts_of(unit), line)
        (kind,) = site.finds
        if not self._spend(self._switch_cost(unit) + _LOOK_COST + end - start):
            return None
        signer: str | None
        if kind == KEY:
            signer = self._recovered_for(unit, function, start, end)
        elif kind == CONTRACT:
            signer = _contract_signer(unit.source, start, end, self._reach.owners)
        else:
            signer = _checker_signer(unit.source, start, end, self._reach.owners)
        return self._followed(unit, function, signer) if signer is not None else None

    def _recovered_for(
        self, unit: _Unit, function: FunctionScope, start: int, end: int
    ) -> str | None:
        """The name a key recovery on the line from ``start`` to ``end`` is compared with.

        Read from the statement itself (``recover(...) == signer`` or
        ``signer != recover(...)``), or from the one name the function compares
        a variable with when the recovery is assigned to that variable and to
        nothing else.
        """
        source = unit.source
        calls = list(_RECOVERY.finditer(source, start, end))
        if len(calls) != 1:
            return None
        close_index = bracket_map(source).close_of(calls[0].end() - 1)
        if close_index is None:
            return None
        after = _COMPARED_AFTER.match(source, close_index + 1)
        if after is not None:
            return _plain(after.group("path"))
        call_start = _call_start(source, calls[0].start())
        if call_start is None:
            return None
        compared = _before(_COMPARED_BEFORE, source, call_start)
        if compared is not None:
            return _plain(compared.group("path")[::-1])
        assigned = _before(_ASSIGNED_BEFORE, source, call_start)
        holder = assigned.group("name")[::-1] if assigned is not None else None
        if holder is None:
            in_tuple = _TUPLE_BEFORE.search(
                source[max(0, call_start - _LOOK_BACK_CHARS) : call_start]
            )
            if in_tuple is None:
                return None
            holder = in_tuple.group("name")
        if not self._spend(function.body_end - function.body_start):
            return None
        name = re.escape(holder)
        body = (function.body_start, function.body_end)
        written = len(re.compile(rf"(?<![\w$.]){name}\s*=(?!=)").findall(source, *body))
        if written != (1 if assigned is not None else 0):
            return None
        uses = list(re.compile(rf"(?<![\w$.]){name}(?![\w$])").finditer(source, *body))
        if not self._spend(_LOOK_COST * len(uses)):
            return None
        compared_with: set[str] = set()
        for use in uses:
            follows = _COMPARED_AFTER.match(source, use.end())
            if follows is not None:
                compared_with.add(_plain(follows.group("path")))
            if source[use.end() : use.end() + 1] in (".", "(", "["):
                continue
            precedes = _before(_COMPARED_BEFORE, source, use.start())
            if precedes is not None:
                compared_with.add(_plain(precedes.group("path")[::-1]))
        return compared_with.pop() if len(compared_with) == 1 else None

    def _followed(self, unit: _Unit, function: FunctionScope, signer: str) -> _Signer | None:
        """``signer`` with its first name replaced by what a local copy says it is.

        ``None`` when the function gives that name a value more than once, or
        writes to one of its fields: the name may then stand for two accounts.
        Also ``None`` when the copies go on past ``_MAX_COPY_STEPS``.
        """
        for _ in range(_MAX_COPY_STEPS + 1):
            head, dot, rest = signer.partition(".")
            copied = self._copy_of(unit, function, head)
            if copied is None:
                drawn_from = self._drawn_from(unit, function, head)
                return _Signer(signer, drawn_from) if drawn_from is not None else None
            signer = copied + dot + rest
        return None

    def _copy_of(self, unit: _Unit, function: FunctionScope, name: str) -> str | None:
        """What ``name`` is a copy of: declared once in the function as ``T name = other;``."""
        write = self._written(unit, function, name)
        if not write.kept or write.value_at is None or not write.plain:
            return None
        value = _COPIED.match(unit.source, write.value_at)
        if value is None:
            return None
        return _plain(value.group("path"))

    def _drawn_from(self, unit: _Unit, function: FunctionScope, name: str) -> frozenset[str] | None:
        """The names the value of ``name`` is worked out from, however many steps back.

        Empty for a name the function never writes to, such as a parameter.
        ``None`` when one of the names does not keep one value, or there are
        more than ``_MAX_DRAWN_NAMES``.
        """
        drawn: set[str] = set()
        queue = [name]
        while queue:
            write = self._written(unit, function, queue.pop())
            if not write.kept:
                return None
            if write.value_at is None:
                continue
            end = unit.source.find(";", write.value_at, function.body_end)
            value_end = end if end != -1 else function.body_end
            for found in _FIRST_NAME.finditer(unit.source, write.value_at, value_end):
                if found.group() not in drawn:
                    if len(drawn) >= _MAX_DRAWN_NAMES:
                        return None
                    drawn.add(found.group())
                    queue.append(found.group())
        return frozenset(drawn)

    def _written(self, unit: _Unit, function: FunctionScope, name: str) -> _Write:
        """How the function writes to ``name``."""
        key = (unit.first + unit.functions.index(function), name)
        if key not in self._writes:
            self._writes[key] = self._read_writes(unit, function, name)
        return self._writes[key]

    def _read_writes(self, unit: _Unit, function: FunctionScope, name: str) -> _Write:
        source = unit.source
        body = (function.body_start, function.body_end)
        if not self._spend(3 * (body[1] - body[0])):
            return _NOT_KEPT
        escaped = re.escape(name)
        to_a_field = re.compile(rf"(?<![\w$.]){escaped}(?:\s*\.\s*{IDENTIFIER})+\s*(?::=|=(?!=))")
        if to_a_field.search(source, *body) is not None:
            return _NOT_KEPT
        plain = list(re.compile(rf"(?<![\w$.]){escaped}\s*(?::=|=(?!=))").finditer(source, *body))
        declared_in_tuple: list[int] = []
        for tuple_write in _TUPLE_WRITE.finditer(source, *body):
            for item in tuple_write.group("items").split(","):
                names = _NAME.findall(item)
                if "." in item:
                    if names and names[0] == name:
                        return _NOT_KEPT
                elif names and names[-1] == name:
                    if len(names) < 2:
                        return _NOT_KEPT
                    declared_in_tuple.append(tuple_write.end())
        if len(plain) + len(declared_in_tuple) > 1:
            return _NOT_KEPT
        if declared_in_tuple:
            return _Write(True, declared_in_tuple[0])
        if not plain:
            return _Write(True)
        if plain[0].group().endswith(":="):
            return _NOT_KEPT
        declared = _before(_DECLARED_BEFORE, source, plain[0].start())
        if declared is None or declared.group("word")[::-1] in _NOT_A_TYPE:
            return _NOT_KEPT
        return _Write(True, plain[0].end(), plain=True)


def _plain(path: str) -> str:
    """A name as written, without the white space around its dots."""
    return "".join(path.split())


def _before(pattern: re.Pattern[str], source: str, at: int) -> re.Match[str] | None:
    """A match of ``pattern`` on the characters just before offset ``at``, read backwards.

    At most ``_LOOK_BACK_CHARS`` of them. The pattern is written back to front,
    and so are the groups of the match. ``None`` when nothing matches, and
    when the match runs to where the look-back stops, because it may then be
    the end of something longer.
    """
    low = max(0, at - _LOOK_BACK_CHARS)
    text = source[low:at][::-1]
    found = pattern.match(text)
    if found is None or (found.end() == len(text) and low > 0):
        return None
    return found


def _call_start(source: str, at: int) -> int | None:
    """Where the call whose member is written at ``at`` begins.

    ``at`` itself when the member follows no dot, and the start of the plain
    name it is called on otherwise. ``None`` when it is called on something
    that is not a plain name.
    """
    if _DOT_BEFORE.match(source[max(0, at - _LOOK_BACK_CHARS) : at][::-1]) is None:
        return at
    found = _before(_RECEIVER_BEFORE, source, at)
    return at - found.end() if found is not None else None


def _asked(source: str, start: int, end: int) -> str | None:
    """The contract an ERC-1271 call on the line from ``start`` to ``end`` is made on.

    ``signer.isValidSignature(...)``, with or without a cast around the name,
    or one low-level call when the line has no such call. ``None`` when the
    line has more than one, or the contract is not written as a plain name.
    """
    calls = list(_ASK_MEMBER.finditer(source, start, end))
    direct = [call for call in calls if call.group("method") == "isValidSignature"]
    chosen = direct or calls
    if len(chosen) != 1:
        return None
    after_dot = chosen[0].start() + 1
    found = _before(_RECEIVER_BEFORE, source, after_dot) or _before(_CAST_BEFORE, source, after_dot)
    if found is None:
        return None
    signer = _plain(found.group("path")[::-1])
    return None if signer in ("this", "super") else signer


def _contract_signer(source: str, start: int, end: int, owners: set[str]) -> str | None:
    """The contract that the ERC-1271 check on the line from ``start`` to ``end`` asks.

    Read from a call to a signature checker library when the line has one, and
    from the call made on the contract otherwise. ``None`` when the line has
    both, because they may be about two signers.
    """
    if _CHECKER_NAME.search(source, start, end) is None:
        return _asked(source, start, end)
    if _ASK_MEMBER.search(source, start, end) is not None:
        return None
    return _checker_signer(source, start, end, owners)


def _checker_signer(source: str, start: int, end: int, owners: set[str]) -> str | None:
    """The signer a signature checker call on the line from ``start`` to ``end`` is given.

    The first argument when the call is written on the library or on nothing,
    and the value it is written on when the library is attached with ``using``.
    """
    calls = list(_CHECKER_NAME.finditer(source, start, end))
    if len(calls) != 1:
        return None
    call = calls[0]
    receiver: str | None = None
    if _DOT_BEFORE.match(source[max(0, call.start() - _LOOK_BACK_CHARS) : call.start()][::-1]):
        found = _before(_RECEIVER_BEFORE, source, call.start())
        if found is None:
            return None
        receiver = _plain(found.group("path")[::-1])
    if receiver is not None and receiver not in owners and receiver not in _CHECKER_LIBRARIES:
        return None if receiver in ("this", "super") else receiver
    spans = bracket_map(source).argument_spans(call.end() - 1)
    if spans is None or len(spans) < 2:
        return None
    first = _PATH_ONLY.fullmatch(source, *spans[0])
    return _plain(first.group("path")) if first is not None else None


def _line_starts(source: str) -> list[int]:
    """Offset at which each line of ``source`` starts."""
    starts = [0]
    position = source.find("\n")
    while position != -1:
        starts.append(position + 1)
        position = source.find("\n", position + 1)
    return starts


def _line_span(source: str, line_starts: list[int], line_index: int) -> tuple[int, int]:
    """``(start, end)`` offsets of a line, without its line end. Empty past the last line."""
    if not 0 <= line_index < len(line_starts):
        return len(source), len(source)
    start = line_starts[line_index]
    end = line_starts[line_index + 1] - 1 if line_index + 1 < len(line_starts) else len(source)
    return start, max(start, end)


def _line_text(source: str, line_starts: list[int], line_index: int) -> str:
    start, end = _line_span(source, line_starts, line_index)
    return source[start:end]


__all__ = [
    "ASKED",
    "CALLEE_DECIDES",
    "CALLERS_UNKNOWN",
    "CONTRACT_FIXED_LENGTH",
    "CONTRACT_ONLY",
    "KEY_ONLY",
    "KEY_OR_CONTRACT",
    "LABEL_KINDS",
    "NOT_APPLICABLE",
    "NOT_ASSESSED",
    "NOT_REACHED",
    "SUPPORT_VALUES",
    "SignerAnswer",
    "assess_signer_support",
    "assess_signer_support_in_set",
    "line_kind",
]
