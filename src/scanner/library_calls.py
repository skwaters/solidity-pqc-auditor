"""Locate calls into signature and curve verification libraries.

A library sink is a call to a verification member of a tracked library, either
qualified (``ECDSA.recover(hash, sig)``) or attached through a ``using`` directive
(``hash.recover(sig)``). Types, errors and hashing helpers on the same library,
such as ``ECDSA.RecoverError`` or ``ECDSA.toEthSignedMessageHash``, are not sinks.

Functions here expect prepared source (comments stripped, strings masked), so
offsets and line numbers match the original file. Standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from scanner.source_lines import line_index, line_starts


@dataclass(frozen=True)
class LibraryRule:
    """Verification members of one tracked library.

    Attributes:
        pattern: The ``matched_pattern`` label reported for this library.
        libraries: Library names as they appear in source.
        members: Regex alternation matching the verification member names.
        attachable: Whether the library is commonly attached with ``using ... for``,
            so that ``value.member(...)`` calls should be reported.
    """

    pattern: str
    libraries: tuple[str, ...]
    members: str
    attachable: bool = False


_SIGNATURE_CHECKER_MEMBERS = r"(?:is|are)Valid\w*Signatures?Now\w*"

LIBRARY_RULES: tuple[LibraryRule, ...] = (
    # OpenZeppelin and Solady ECDSA. The Upgradeable name is the copy of the library
    # in @openzeppelin/contracts-upgradeable v4.
    LibraryRule(
        pattern="ECDSA.",
        libraries=("ECDSA", "ECDSAUpgradeable"),
        members=r"recover|tryRecover|recoverCalldata|tryRecoverCalldata",
        attachable=True,
    ),
    # OpenZeppelin SignatureChecker, and its v4 Upgradeable copy.
    LibraryRule(
        pattern="SignatureChecker.",
        libraries=("SignatureChecker", "SignatureCheckerUpgradeable"),
        members=_SIGNATURE_CHECKER_MEMBERS,
        attachable=True,
    ),
    # OpenZeppelin and Solady P256.
    LibraryRule(
        pattern="P256.",
        libraries=("P256",),
        members=r"verify\w*|tryVerify\w*|recovery",
    ),
    # OpenZeppelin RSA.
    LibraryRule(
        pattern="RSA.",
        libraries=("RSA",),
        members=r"pkcs1\w*",
    ),
    # Solady SignatureCheckerLib.
    LibraryRule(
        pattern="SignatureCheckerLib.",
        libraries=("SignatureCheckerLib",),
        members=_SIGNATURE_CHECKER_MEMBERS,
        attachable=True,
    ),
    # webauthn-sol, Solady and OpenZeppelin WebAuthn (P-256 passkey assertions).
    LibraryRule(
        pattern="WebAuthn.",
        libraries=("WebAuthn",),
        members=r"verify\w*|tryVerify\w*",
    ),
    # FreshCryptoLib secp256r1.
    LibraryRule(
        pattern="FCL_ecdsa.",
        libraries=("FCL_ecdsa", "FCL_ecdsa_utils"),
        members=r"ecdsa_verify\w*|ecdsa_precomputed_verify\w*|ec_recover_r1",
    ),
)


def _library_names(rule: LibraryRule) -> str:
    return "|".join(re.escape(name) for name in rule.libraries)


def _qualified_call(rule: LibraryRule) -> re.Pattern[str]:
    """Match ``Library.member(`` and capture the member name."""
    return re.compile(
        rf"(?<![.\w$])(?:{_library_names(rule)})\s*\.\s*(?P<member>(?:{rule.members}))\s*\("
    )


def _attached_call(rule: LibraryRule) -> re.Pattern[str]:
    """Match ``.member(`` on any receiver and capture the member name."""
    return re.compile(rf"\.\s*(?P<member>(?:{rule.members}))\s*\(")


def _using_directive(rule: LibraryRule) -> re.Pattern[str]:
    """Match ``using Library for`` (optionally namespaced) for this library."""
    return re.compile(rf"\busing\s+(?:[\w$]+\s*\.\s*)*(?:{_library_names(rule)})\s+for\b")


_QUALIFIED_CALLS = {rule.pattern: _qualified_call(rule) for rule in LIBRARY_RULES}
_ATTACHED_CALLS = {rule.pattern: _attached_call(rule) for rule in LIBRARY_RULES if rule.attachable}
_USING_DIRECTIVES = {
    rule.pattern: _using_directive(rule) for rule in LIBRARY_RULES if rule.attachable
}


def library_patterns() -> tuple[str, ...]:
    """Every ``matched_pattern`` label this module can report."""
    return tuple(rule.pattern for rule in LIBRARY_RULES)


def find_library_calls(prepared_source: str) -> list[tuple[int, str]]:
    """Return ``(0-based line index, pattern)`` for each library verification call.

    The line is the one holding the member name. Results are ordered by line, then
    by rule order. A pattern is reported once per line.
    """
    starts = line_starts(prepared_source)
    hits: set[tuple[int, int]] = set()
    for rule_index, rule in enumerate(LIBRARY_RULES):
        for offset in _member_offsets(prepared_source, rule):
            hits.add((line_index(starts, offset), rule_index))
    return [(line, LIBRARY_RULES[rule_index].pattern) for line, rule_index in sorted(hits)]


def _member_offsets(source: str, rule: LibraryRule) -> list[int]:
    """Offsets of the member name in each verification call for ``rule``."""
    offsets = [match.start("member") for match in _QUALIFIED_CALLS[rule.pattern].finditer(source)]
    if rule.attachable and _USING_DIRECTIVES[rule.pattern].search(source):
        offsets.extend(
            match.start("member") for match in _ATTACHED_CALLS[rule.pattern].finditer(source)
        )
    return offsets
