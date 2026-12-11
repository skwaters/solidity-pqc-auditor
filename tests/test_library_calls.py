"""Library sinks are verification calls, qualified or attached; other references are not."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from llm.classifier import ModelRouterConfig, map_matched_pattern_to_primitive, select_model
from scanner.library_calls import LIBRARY_RULES, find_library_calls, library_patterns
from scanner.sink_scanner import prepare_source_for_scan, scan_solidity_file
from schemas.audit_schema import PrimitiveType


def _scan(tmp_path: Path, source: str) -> list[tuple[int, str]]:
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def _contract(body: str, *, directives: str = "") -> str:
    return (
        "contract A {\n"
        f"    {directives}\n"
        "    function f(address signer, bytes32 hash, bytes memory sig) external view {\n"
        f"        {body}\n"
        "    }\n"
        "}\n"
    )


# --- Attached calls (using ... for) -------------------------------------------------


@pytest.mark.parametrize(
    ("directive", "call", "expected"),
    [
        ("using ECDSA for bytes32;", "address a = hash.recover(sig);", "ECDSA."),
        ("using ECDSA for bytes32;", "(address a, , ) = hash.tryRecover(sig);", "ECDSA."),
        ("using ECDSA for bytes32;", "address a = hash.recoverCalldata(sig);", "ECDSA."),
        ("using ECDSA for bytes32;", "address a = hash . recover (sig);", "ECDSA."),
        ("using ECDSA for *;", "address a = hash.recover(sig);", "ECDSA."),
        ("using utils.ECDSA for bytes32;", "address a = hash.recover(sig);", "ECDSA."),
        (
            "using SignatureChecker for address;",
            "bool ok = signer.isValidSignatureNow(hash, sig);",
            "SignatureChecker.",
        ),
        (
            "using SignatureCheckerLib for address;",
            "bool ok = signer.isValidSignatureNowCalldata(hash, sig);",
            "SignatureCheckerLib.",
        ),
    ],
)
def test_attached_verification_call_is_reported(
    tmp_path: Path, directive: str, call: str, expected: str
) -> None:
    assert _scan(tmp_path, _contract(call, directives=directive)) == [(4, expected)]


def test_chained_attached_call_cites_the_member_line(tmp_path: Path) -> None:
    source = _contract(
        "(address a, , ) = _hashTypedDataV4(\n"
        "            keccak256(abi.encode(hash))\n"
        "        ).tryRecover(sig);",
        directives="using ECDSA for bytes32;",
    )
    assert _scan(tmp_path, source) == [(6, "ECDSA.")]


def test_file_level_using_directive_is_honoured(tmp_path: Path) -> None:
    source = "using ECDSA for bytes32;\n" + _contract("address a = hash.recover(sig);")
    assert _scan(tmp_path, source) == [(5, "ECDSA.")]


@pytest.mark.parametrize(
    "call",
    [
        "address a = hash.recover(sig);",
        "(address a, , ) = hash.tryRecover(sig);",
        "bool ok = signer.isValidSignatureNow(hash, sig);",
        "vault.recover(signer);",
    ],
)
def test_attached_member_without_a_using_directive_is_not_reported(
    tmp_path: Path, call: str
) -> None:
    assert _scan(tmp_path, _contract(call)) == []


@pytest.mark.parametrize(
    ("directive", "call"),
    [
        # A directive for one library does not enable another library's members.
        ("using ECDSA for bytes32;", "bool ok = signer.isValidSignatureNow(hash, sig);"),
        ("using SignatureChecker for address;", "address a = hash.recover(sig);"),
        # Non-verification members of an attached library.
        ("using ECDSA for bytes32;", "bytes32 d = hash.toEthSignedMessageHash();"),
        ("using ECDSA for bytes32;", "bool ok = proof.verify(hash);"),
        # Libraries that are not attached by convention.
        ("using P256 for bytes32;", "bool ok = hash.verify(sig);"),
        ("using RSA for bytes32;", "bool ok = hash.pkcs1Sha256(sig);"),
        # Unrelated directives.
        ("using SafeERC20 for IERC20;", "address a = hash.recover(sig);"),
        ("using MyECDSA for bytes32;", "address a = hash.recover(sig);"),
    ],
)
def test_attached_calls_outside_the_directive_scope_are_not_reported(
    tmp_path: Path, directive: str, call: str
) -> None:
    assert _scan(tmp_path, _contract(call, directives=directive)) == []


def test_using_directive_and_import_lines_are_not_sinks(tmp_path: Path) -> None:
    source = (
        'import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";\n'
        "contract A {\n"
        "    using ECDSA for bytes32;\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


# --- Qualified calls ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("address a = ECDSA.recover(hash, sig);", "ECDSA."),
        ("(address a, , ) = ECDSA.tryRecover(hash, sig);", "ECDSA."),
        ("address a = ECDSA.recoverCalldata(hash, sig);", "ECDSA."),
        ("address a = ECDSA.tryRecoverCalldata(hash, sig);", "ECDSA."),
        ("address a = ECDSA . recover (hash, sig);", "ECDSA."),
        ("bool ok = SignatureChecker.isValidSignatureNow(signer, hash, sig);", "SignatureChecker."),
        (
            "bool ok = SignatureChecker.isValidERC1271SignatureNow(signer, hash, sig);",
            "SignatureChecker.",
        ),
        ("bool ok = SignatureChecker.areValidSignaturesNow(hash, sig);", "SignatureChecker."),
        (
            "bool ok = SignatureCheckerLib.isValidSignatureNow(signer, hash, sig);",
            "SignatureCheckerLib.",
        ),
        (
            "bool ok = SignatureCheckerLib.isValidSignatureNowCalldata(signer, hash, sig);",
            "SignatureCheckerLib.",
        ),
        (
            "bool ok = SignatureCheckerLib.isValidERC6492SignatureNow(signer, hash, sig);",
            "SignatureCheckerLib.",
        ),
        ("bool ok = P256.verify(hash, r, s, x, y);", "P256."),
        ("bool ok = P256.verifySignature(hash, r, s, x, y);", "P256."),
        ("bool ok = P256.verifySignatureAllowMalleability(hash, r, s, x, y);", "P256."),
        ("(bytes32 x, bytes32 y) = P256.recovery(hash, v, r, s);", "P256."),
        ("bool ok = RSA.pkcs1Sha256(hash, sig, e, n);", "RSA."),
        ("bool ok = RSA.pkcs1(hash, sig, e, n);", "RSA."),
        ("bool ok = WebAuthn.verify(challenge, true, auth, x, y);", "WebAuthn."),
        ("bool ok = WebAuthn.verify({challenge: c, requireUV: false, x: x, y: y});", "WebAuthn."),
        ("bool ok = FCL_ecdsa.ecdsa_verify(hash, r, s, x, y);", "FCL_ecdsa."),
        ("bool ok = FCL_ecdsa_utils.ecdsa_verify(hash, r, s, x, y);", "FCL_ecdsa."),
        ("bool ok = FCL_ecdsa.ecdsa_precomputed_verify(hash, r, s, prec);", "FCL_ecdsa."),
    ],
)
def test_qualified_verification_call_is_reported(tmp_path: Path, call: str, expected: str) -> None:
    assert _scan(tmp_path, _contract(call)) == [(4, expected)]


def test_qualified_call_spanning_lines_cites_the_member_line(tmp_path: Path) -> None:
    source = _contract("address a = ECDSA\n            .recover(hash, sig);")
    assert _scan(tmp_path, source) == [(5, "ECDSA.")]


def test_native_and_solidity_p256_members_keep_their_extra_labels(tmp_path: Path) -> None:
    source = _contract("bool ok = P256.verifyNative(hash, r, s, x, y);")
    assert _scan(tmp_path, source) == [(4, "P256."), (4, "verifyNative")]


@pytest.mark.parametrize(
    "body",
    [
        # Types, errors and constants.
        "ECDSA.RecoverError err;",
        "bool ok = err == ECDSA.RecoverError.NoError;",
        "bytes4 s = ECDSA.ECDSAInvalidSignature.selector;",
        "WebAuthn.WebAuthnAuth memory auth = abi.decode(sig, (WebAuthn.WebAuthnAuth));",
        "uint256 n = P256.N;",
        "RSA.PublicKey memory key;",
        # Hashing and validation helpers that verify nothing.
        "bytes32 d = ECDSA.toEthSignedMessageHash(hash);",
        "bytes32 d = ECDSA.canonicalHash(sig);",
        "bytes32 d = SignatureCheckerLib.toEthSignedMessageHash(hash);",
        "bool ok = P256.isValidPublicKey(x, y);",
        "bool ok = FCL_ecdsa.ecAff_isOnCurve(x, y);",
        # Longer or different names.
        "address a = ECDSA.recovered;",
        "address a = ECDSA.recoverSigner(hash, sig);",
        "address a = MyECDSA.recover(hash, sig);",
        "address a = lib.ECDSA.recover(hash, sig);",
        "bool ok = SignatureChecker.isValidSignatureLater(signer, hash, sig);",
        # A member reference without a call.
        "function(bytes32, bytes memory) pure returns (address) g = ECDSA.recover;",
    ],
)
def test_non_verification_references_are_not_reported(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _contract(body)) == []


def test_library_definitions_are_not_reported(tmp_path: Path) -> None:
    source = (
        "library ECDSA {\n"
        "    function recover(bytes32 hash, bytes memory sig) internal pure returns (address) {\n"
        "        return address(0);\n"
        "    }\n"
        "    function tryRecover(bytes32 hash, bytes memory sig) internal pure returns (bool) {\n"
        "        return false;\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_library_calls_in_comments_and_strings_are_ignored(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    using ECDSA for bytes32;\n"
        "    // address a = hash.recover(sig);\n"
        "    /* bool ok = WebAuthn.verify(c, true, auth, x, y); */\n"
        "    function f() external pure returns (string memory) {\n"
        '        return "ECDSA.recover(hash, sig) FCL_ecdsa.ecdsa_verify(h, r, s, x, y)";\n'
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_qualified_call_on_a_line_with_a_type_reference_is_reported_once(tmp_path: Path) -> None:
    source = _contract("(address a, ECDSA.RecoverError err, ) = ECDSA.tryRecover(hash, sig);")
    assert _scan(tmp_path, source) == [(4, "ECDSA.")]


def test_qualified_and_attached_match_on_one_line_is_reported_once(tmp_path: Path) -> None:
    source = _contract(
        "address a = ECDSA.recover(hash, sig); address b = hash.recover(sig);",
        directives="using ECDSA for bytes32;",
    )
    assert _scan(tmp_path, source) == [(4, "ECDSA.")]


def test_two_libraries_on_one_line_follow_rule_order(tmp_path: Path) -> None:
    source = _contract(
        "bool ok = WebAuthn.verify(c, true, auth, x, y) || ECDSA.recover(hash, sig) == signer;"
    )
    assert _scan(tmp_path, source) == [(4, "ECDSA."), (4, "WebAuthn.")]


# --- Module contracts ---------------------------------------------------------------


def test_find_library_calls_returns_zero_based_lines_in_order() -> None:
    source = prepare_source_for_scan(
        _contract("bool ok = RSA.pkcs1Sha256(hash, sig, e, n);\n        ECDSA.recover(hash, sig);")
    )
    assert find_library_calls(source) == [(3, "RSA."), (4, "ECDSA.")]


def test_find_library_calls_on_empty_source() -> None:
    assert find_library_calls("") == []


def test_library_rules_are_well_formed() -> None:
    patterns = library_patterns()
    assert len(set(patterns)) == len(patterns)
    assert set(patterns) >= {"ECDSA.", "SignatureChecker.", "P256.", "RSA."}
    for rule in LIBRARY_RULES:
        assert rule.pattern.endswith(".")
        assert rule.libraries
        assert all(name.strip() == name and name for name in rule.libraries)
        re.compile(rule.members)
    names = [name for rule in LIBRARY_RULES for name in rule.libraries]
    assert len(set(names)) == len(names)


@pytest.mark.parametrize(
    ("pattern", "primitive"),
    [
        ("ECDSA.", PrimitiveType.ECDSA),
        ("SignatureChecker.", PrimitiveType.SIGNATURE_CHECKER),
        ("SignatureCheckerLib.", PrimitiveType.SIGNATURE_CHECKER),
        ("P256.", PrimitiveType.P256),
        ("WebAuthn.", PrimitiveType.P256),
        ("FCL_ecdsa.", PrimitiveType.P256),
        ("RSA.", PrimitiveType.RSA),
    ],
)
def test_library_pattern_maps_to_its_primitive(pattern: str, primitive: PrimitiveType) -> None:
    assert map_matched_pattern_to_primitive(pattern) is primitive


def test_every_library_pattern_has_a_primitive_and_a_model_route() -> None:
    router = ModelRouterConfig()
    for pattern in library_patterns():
        assert isinstance(map_matched_pattern_to_primitive(pattern), PrimitiveType)
        assert select_model(pattern, "return lib.call(hash, sig);", router) == router.fast_model
        assert (
            select_model(pattern, "assembly { pop(staticcall(gas(), 1, 0, 0, 0, 0)) }", router)
            == router.reasoning_model
        )


@pytest.mark.parametrize("pattern", ["SignatureCheckerLib", "WebAuthn", "FCL_ecdsa", "ECDSA", ""])
def test_library_names_without_the_trailing_dot_are_not_patterns(pattern: str) -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        map_matched_pattern_to_primitive(pattern)


# --- OpenZeppelin Upgradeable library names (issue #93) -----------------------------


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ("address a = ECDSAUpgradeable.recover(hash, sig);", "ECDSA."),
        ("(address a, ) = ECDSAUpgradeable.tryRecover(hash, sig);", "ECDSA."),
        ("address a = ECDSAUpgradeable . recover (hash, sig);", "ECDSA."),
        (
            "bool ok = SignatureCheckerUpgradeable.isValidSignatureNow(signer, hash, sig);",
            "SignatureChecker.",
        ),
        (
            "bool ok = SignatureCheckerUpgradeable.isValidERC1271SignatureNow(signer, hash, sig);",
            "SignatureChecker.",
        ),
    ],
)
def test_qualified_upgradeable_call_is_reported(tmp_path: Path, call: str, expected: str) -> None:
    assert _scan(tmp_path, _contract(call)) == [(4, expected)]


@pytest.mark.parametrize(
    ("directive", "call", "expected"),
    [
        ("using ECDSAUpgradeable for bytes32;", "address a = hash.recover(sig);", "ECDSA."),
        (
            "using ECDSAUpgradeable for bytes32;",
            "(address a, ) = hash.tryRecover(sig);",
            "ECDSA.",
        ),
        (
            "using SignatureCheckerUpgradeable for address;",
            "bool ok = signer.isValidSignatureNow(hash, sig);",
            "SignatureChecker.",
        ),
        (
            "using oz.SignatureCheckerUpgradeable for address;",
            "bool ok = signer.isValidSignatureNow(hash, sig);",
            "SignatureChecker.",
        ),
    ],
)
def test_attached_upgradeable_call_is_reported(
    tmp_path: Path, directive: str, call: str, expected: str
) -> None:
    assert _scan(tmp_path, _contract(call, directives=directive)) == [(4, expected)]


@pytest.mark.parametrize(
    "body",
    [
        "bytes32 d = ECDSAUpgradeable.toEthSignedMessageHash(hash);",
        "ECDSAUpgradeable.RecoverError e;",
        "address a = MyECDSAUpgradeable.recover(hash, sig);",
        "address a = ECDSAUpgradeableV2.recover(hash, sig);",
        "address a = ECDSAUpgradeables.recover(hash, sig);",
        "address a = lib.ECDSAUpgradeable_.recover(hash, sig);",
        "bool ok = SignatureCheckerUpgradeable.isContract(signer);",
        "bool ok = P256Upgradeable.verify(hash, hash, hash, hash, hash);",
        "bool ok = RSAUpgradeable.pkcs1Sha256(hash, sig, sig, sig);",
    ],
)
def test_other_upgradeable_references_are_not_reported(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _contract(body)) == []


@pytest.mark.parametrize(
    ("directive", "call"),
    [
        ("", "address a = hash.recover(sig);"),
        ("", "bool ok = signer.isValidSignatureNow(hash, sig);"),
        ("using ECDSAUpgradeable for bytes32;", "bool ok = signer.isValidSignatureNow(hash, sig);"),
        ("using SignatureCheckerUpgradeable for address;", "address a = hash.recover(sig);"),
        ("using AddressUpgradeable for address;", "address a = hash.recover(sig);"),
    ],
)
def test_attached_member_needs_the_matching_upgradeable_directive(
    tmp_path: Path, directive: str, call: str
) -> None:
    assert _scan(tmp_path, _contract(call, directives=directive)) == []


def test_upgradeable_import_and_using_lines_are_not_sinks(tmp_path: Path) -> None:
    source = (
        'import {ECDSAUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/'
        'cryptography/ECDSAUpgradeable.sol";\n'
        "contract A {\n"
        "    using ECDSAUpgradeable for bytes32;\n"
        "    using SignatureCheckerUpgradeable for address;\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_upgradeable_names_share_the_rule_of_their_base_library() -> None:
    by_name = {name: rule for rule in LIBRARY_RULES for name in rule.libraries}
    assert by_name["ECDSAUpgradeable"] is by_name["ECDSA"]
    assert by_name["SignatureCheckerUpgradeable"] is by_name["SignatureChecker"]
    assert by_name["ECDSAUpgradeable"].pattern == "ECDSA."
    assert by_name["SignatureCheckerUpgradeable"].pattern == "SignatureChecker."


def test_no_library_name_is_listed_twice() -> None:
    names = [name for rule in LIBRARY_RULES for name in rule.libraries]
    assert len(names) == len(set(names))
    assert all(name.isidentifier() for name in names)


def test_upgradeable_names_add_no_pattern_label() -> None:
    assert not any("Upgradeable" in pattern for pattern in library_patterns())


def test_upgradeable_finding_maps_to_the_base_primitive(tmp_path: Path) -> None:
    source = _contract(
        "bool ok = signer.isValidSignatureNow(hash, sig);",
        directives="using SignatureCheckerUpgradeable for address;",
    )
    ((line, pattern),) = _scan(tmp_path, source)
    assert line == 4
    assert map_matched_pattern_to_primitive(pattern) is PrimitiveType.SIGNATURE_CHECKER
