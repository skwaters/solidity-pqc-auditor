"""DAI-style, ERC-721 and Permit2 permits, and selector- or string-encoded signature calls."""

from __future__ import annotations

from pathlib import Path

import pytest

from llm.classifier import ModelRouterConfig, map_matched_pattern_to_primitive, select_model
from llm.reference_notes import load_reference_notes, retrieve_reference_notes
from pipeline.audit import build_scan_only_report
from scanner.citation_guardrails import validate_finding_against_source
from scanner.indirect_calls import INDIRECT_RULES, find_indirect_signature_calls
from scanner.sink_scanner import (
    prepare_source_for_scan,
    scan_solidity_file,
    strip_solidity_comments,
)
from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)

ERC2612_ARGS = "owner, spender, value, deadline, v, r, s"
DAI_ARGS = "holder, spender, nonce, expiry, true, v, r, s"
ERC721_ARGS = "spender, tokenId, deadline, v, r, s"
TRANSFER_ARGS = "permit, transferDetails, owner, signature"
WITNESS_ARGS = "permit, transferDetails, owner, witness, witnessTypeString, signature"


def _scan(tmp_path: Path, source: str) -> list[tuple[int, str]]:
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def _contract(body: str) -> str:
    """Wrap a statement in a contract; the statement starts on line 3."""
    return (
        "contract A {\n"
        "    function f(address signer, bytes32 hash, bytes memory sig) external {\n"
        f"        {body}\n"
        "    }\n"
        "}\n"
    )


# --- Shapes that are reported ------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "pattern"),
    [
        # DAI-style permit, eight arguments.
        (f"dai.permit({DAI_ARGS});", "permit"),
        (f"IDaiLikePermit(token).permit({DAI_ARGS});", "permit"),
        (f"try IDaiLikePermit(token).permit({DAI_ARGS}) {{}} catch {{}}", "permit"),
        (f"bytes memory d = abi.encodeCall(IDai.permit, ({DAI_ARGS}));", "permit"),
        (f"bytes memory d = abi.encodeWithSelector(IDai.permit.selector, {DAI_ARGS});", "permit"),
        # ERC-721 permit, six arguments.
        (f"positions.permit({ERC721_ARGS});", "ERC721.permit"),
        (f"IERC721Permit(nft).permit({ERC721_ARGS});", "ERC721.permit"),
        ("POSITION_MANAGER.permit(address(this), tokenId, deadline, v, r, s);", "ERC721.permit"),
        (f"bytes memory d = abi.encodeCall(INft.permit, ({ERC721_ARGS}));", "ERC721.permit"),
        (
            f"bytes memory d = abi.encodeWithSelector(INft.permit.selector, {ERC721_ARGS});",
            "ERC721.permit",
        ),
        # Permit2 allowance permit, by receiver name.
        ("permit2.permit(owner, permitSingle, signature);", "Permit2."),
        ("PERMIT2.permit(owner, permitBatch, signature);", "Permit2."),
        ("_permit2.permit(owner, permitSingle, signature);", "Permit2."),
        ("IPermit2(target).permit(owner, permitSingle, signature);", "Permit2."),
        ("IAllowanceTransfer(target).permit(owner, permitSingle, signature);", "Permit2."),
        ("try permit2.permit(owner, permitSingle, signature) {} catch {}", "Permit2."),
        ("config.permit2.permit(owner, permitSingle, signature);", "Permit2."),
        ("_storage().PERMIT2.permit(owner, permitSingle, signature);", "Permit2."),
        ("$ . permit2 . permit(owner, permitSingle, signature);", "Permit2."),
        (
            "bytes memory d = abi.encodeCall(IPermit2.permit, (owner, permitSingle, signature));",
            "Permit2.",
        ),
        (
            "bytes memory d = abi.encodeCall(IAllowanceTransfer.permit, (owner, single, sig));",
            "Permit2.",
        ),
        (
            "bytes memory d = abi.encodeWithSelector(IPermit2.permit.selector, owner, one, sig);",
            "Permit2.",
        ),
        # Permit2 signature transfers, on any receiver.
        (f"permit2.permitTransferFrom({TRANSFER_ARGS});", "Permit2."),
        (f"ISignatureTransfer(target).permitTransferFrom({TRANSFER_ARGS});", "Permit2."),
        (f"router.permitTransferFrom({TRANSFER_ARGS});", "Permit2."),
        (f"permit2.permitWitnessTransferFrom({WITNESS_ARGS});", "Permit2."),
        (f"x.permitWitnessTransferFrom({WITNESS_ARGS});", "Permit2."),
        (
            f"bytes memory d = abi.encodeCall(IPermit2.permitTransferFrom, ({TRANSFER_ARGS}));",
            "Permit2.",
        ),
    ],
)
def test_permit_shapes_are_reported(tmp_path: Path, body: str, pattern: str) -> None:
    assert _scan(tmp_path, _contract(body)) == [(3, pattern)]


def test_erc2612_permit_is_still_reported(tmp_path: Path) -> None:
    assert _scan(tmp_path, _contract(f"token.permit({ERC2612_ARGS});")) == [(3, "permit")]


@pytest.mark.parametrize(
    ("body", "pattern"),
    [
        (
            'abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, sig)',
            "isValidSignature",
        ),
        (
            "abi.encodeWithSignature('isValidSignature(bytes32,bytes)', hash, sig)",
            "isValidSignature",
        ),
        (
            'abi . encodeWithSignature ( "isValidSignature(bytes32,bytes)" , hash, sig)',
            "isValidSignature",
        ),
        (
            'abi.encodeWithSignature("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"'
            ", o, s, a, d, v, r, t)",
            "permit",
        ),
        (
            'abi.encodeWithSignature("permit(address,uint256,uint256,uint8,bytes32,bytes32)"'
            ", s, i, d, v, r, t)",
            "ERC721.permit",
        ),
        ("abi.encodeWithSelector(0x1626ba7e, hash, sig)", "isValidSignature"),
        ("abi.encodeWithSelector(0x1626BA7E, hash, sig)", "isValidSignature"),
        ("abi.encodeWithSelector(bytes4(0x1626ba7e), hash, sig)", "isValidSignature"),
        ("abi.encodeWithSelector(0xd505accf, o, s, a, d, v, r, t)", "permit"),
        ("abi.encodeWithSelector(0x8fcbaf0c, o, s, n, e, true, v, r, t)", "permit"),
        ("abi.encodeWithSelector(0x7ac2ff7b, s, i, d, v, r, t)", "ERC721.permit"),
        ("abi.encodeWithSelector(0x30f28b7a, p, t, o, sig)", "Permit2."),
    ],
)
def test_string_and_literal_selector_encodings_are_reported(
    tmp_path: Path, body: str, pattern: str
) -> None:
    source = _contract(f"(bool ok, ) = signer.staticcall({body});")
    assert _scan(tmp_path, source) == [(3, pattern)]


def test_string_encoded_call_cites_the_line_with_the_signature(tmp_path: Path) -> None:
    source = _contract(
        "bytes memory d = abi.encodeWithSignature(\n"
        '            "isValidSignature(bytes32,bytes)",\n'
        "            hash,\n"
        "            sig\n"
        "        );"
    )
    assert _scan(tmp_path, source) == [(4, "isValidSignature")]


def test_permit_shapes_in_one_function_keep_their_own_patterns(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    function f() external {\n"
        f"        token.permit({ERC2612_ARGS});\n"
        f"        dai.permit({DAI_ARGS});\n"
        f"        nft.permit({ERC721_ARGS});\n"
        "        permit2.permit(owner, permitSingle, signature);\n"
        f"        permit2.permitTransferFrom({TRANSFER_ARGS});\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == [
        (3, "permit"),
        (4, "permit"),
        (5, "ERC721.permit"),
        (6, "Permit2."),
        (7, "Permit2."),
    ]


# --- Shapes that are not reported --------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # A three-argument permit on a receiver that does not name Permit2.
        "guard.permit(src, dst, sig);",
        "token.permit(owner, permitSingle, signature);",
        "IGuard(target).permit(src, dst, sig);",
        "config.token.permit(owner, permitSingle, signature);",
        "permit2.token.permit(owner, permitSingle, signature);",
        "guards[permit2].permit(owner, permitSingle, signature);",
        "bytes memory d = abi.encodeCall(IGuard.permit, (src, dst, sig));",
        # Permit2 functions with the wrong number of arguments.
        "permit2.permit(owner, permitSingle);",
        "permit2.permitTransferFrom(permit, transferDetails, owner);",
        "permit2.permitWitnessTransferFrom(permit, transferDetails, owner, signature);",
        # Permit2 functions that take no signature.
        "permit2.transferFrom(from, to, amount, token);",
        "permit2.approve(token, spender, amount, expiration);",
        "permit2.lockdown(approvals);",
        # Internal calls, super calls and other names.
        f"permit({DAI_ARGS});",
        f"super.permit({ERC721_ARGS});",
        f"_permit({ERC721_ARGS});",
        f"permitTransferFrom({TRANSFER_ARGS});",
        f"super.permitTransferFrom({TRANSFER_ARGS});",
        f"nft.selfPermit({ERC721_ARGS});",
        # Token permits that pass the signature as bytes.
        "nft.permit(spender, tokenId, deadline, sig);",
        "nft.permit(spender, tokenId, deadline, nonce, sig);",
        # Selector references and comparisons.
        "bytes4 sel = IPermit2.permit.selector;",
        "bool same = sel == 0x1626ba7e;",
        "bytes4 magic = 0x1626ba7e;",
        "bytes4 sel = bytes4(keccak256('isValidSignature(bytes32,bytes)'));",
        # Encodings of other functions.
        'bytes memory d = abi.encodeWithSignature("transfer(address,uint256)", to, amount);',
        'bytes memory d = abi.encodeWithSignature("isValidSignature(bytes,bytes)", a, b);',
        'bytes memory d = abi.encodeWithSignature("isValidSignature", hash, sig);',
        "bytes memory d = abi.encodeWithSignature(signatureString, hash, sig);",
        "bytes memory d = abi.encodeWithSelector(0xa9059cbb, to, amount);",
        "bytes memory d = abi.encodeWithSelector(selector, hash, sig);",
        "bytes memory d = abi.encodeWithSelector();",
        'bytes memory d = abi.encodePacked("isValidSignature(bytes32,bytes)");',
        'string memory s = "abi.encodeWithSignature(isValidSignature(bytes32,bytes))";',
        '// abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, sig);',
        '/* abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, sig); */',
        "// permit2.permit(owner, permitSingle, signature);",
    ],
)
def test_other_shapes_are_not_reported(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _contract(body)) == []


def test_declarations_and_implementations_are_not_reported(tmp_path: Path) -> None:
    source = (
        "interface IDaiLikePermit {\n"
        "    function permit(address holder, address spender, uint256 nonce, uint256 expiry,\n"
        "        bool allowed, uint8 v, bytes32 r, bytes32 s) external;\n"
        "}\n"
        "interface IERC721Permit {\n"
        "    function permit(address spender, uint256 tokenId, uint256 deadline,\n"
        "        uint8 v, bytes32 r, bytes32 s) external payable;\n"
        "}\n"
        "contract Permit2Like {\n"
        "    function permit(address owner, PermitSingle memory single, bytes calldata sig)\n"
        "        external {}\n"
        "    function permitTransferFrom(PermitTransferFrom memory permit,\n"
        "        SignatureTransferDetails calldata details, address owner, bytes calldata sig)\n"
        "        external {}\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_string_encoded_call_needs_the_readable_source() -> None:
    source = _contract(
        'signer.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)"));'
    )
    prepared = prepare_source_for_scan(source)
    readable = strip_solidity_comments(source)
    assert find_indirect_signature_calls(prepared) == []
    assert find_indirect_signature_calls(prepared, readable) == [(2, "isValidSignature")]
    assert find_indirect_signature_calls(prepared, readable + " ") == []


def test_unterminated_signature_string_is_ignored() -> None:
    source = 'contract A { bytes d = abi.encodeWithSignature("isValidSignature(bytes32,bytes)'
    assert find_indirect_signature_calls(prepare_source_for_scan(source), source) == []


def test_seven_argument_permit_on_another_standard_is_reported_as_erc20(tmp_path: Path) -> None:
    """Documented limit: the scanner counts arguments and does not know their types."""
    source = _contract("token.permit(owner, address(this), true, deadline, v, r, s);")
    assert _scan(tmp_path, source) == [(3, "permit")]


# --- Rules, mapping, routing and notes ---------------------------------------------


def test_permit2_permit_is_the_only_permit_rule_with_a_receiver_requirement() -> None:
    with_receiver = [rule for rule in INDIRECT_RULES if rule.receiver is not None]
    assert [(rule.pattern, rule.function) for rule in with_receiver] == [
        ("Permit2.", "permit"),
        ("validateSignatures", "validateSignatures"),
    ]
    assert with_receiver[0].argument_counts == frozenset({3})
    for name in ("permit2", "PERMIT2", "_permit2", "IPermit2", "IAllowanceTransfer"):
        assert with_receiver[0].receiver.search(name)  # type: ignore[union-attr]
    for name in ("token", "permit", "guard", ""):
        assert with_receiver[0].receiver.search(name) is None  # type: ignore[union-attr]


def test_permit_argument_counts_do_not_overlap() -> None:
    counts = [
        rule.argument_counts
        for rule in INDIRECT_RULES
        if rule.function == "permit" and rule.argument_counts is not None
    ]
    assert counts == [frozenset({7, 8}), frozenset({6}), frozenset({3})]
    assert sum(len(item) for item in counts) == len(frozenset().union(*counts))


@pytest.mark.parametrize(
    ("pattern", "primitive"),
    [
        ("permit", PrimitiveType.ERC2612_PERMIT),
        ("ERC721.permit", PrimitiveType.ERC721_PERMIT),
        ("Permit2.", PrimitiveType.PERMIT2),
    ],
)
def test_pattern_maps_to_its_primitive(pattern: str, primitive: PrimitiveType) -> None:
    assert map_matched_pattern_to_primitive(pattern) is primitive


@pytest.mark.parametrize("pattern", ["ERC721.", "erc721.permit", "Permit2", "permit2.", "ERC721"])
def test_near_miss_patterns_are_rejected(pattern: str) -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        map_matched_pattern_to_primitive(pattern)


@pytest.mark.parametrize("pattern", ["ERC721.permit", "Permit2."])
def test_new_patterns_route_to_a_model(pattern: str) -> None:
    router = ModelRouterConfig()
    assert select_model(pattern, "permit2.permit(owner, single, sig);", router) == router.fast_model
    assembly = "assembly { pop(call(gas(), p, 0, add(0x1c, ptr), 0x124, 0, 0)) }"
    assert select_model(pattern, assembly, router) == router.reasoning_model


def test_new_primitive_types_have_stable_values() -> None:
    assert PrimitiveType.ERC721_PERMIT.value == "ERC721_PERMIT"
    assert PrimitiveType.PERMIT2.value == "PERMIT2"
    assert PrimitiveType("ERC721_PERMIT") is PrimitiveType.ERC721_PERMIT
    assert PrimitiveType("PERMIT2") is PrimitiveType.PERMIT2


@pytest.mark.parametrize("value", ["permit2", "PERMIT_2", "ERC721", "ERC721PERMIT", "DAI_PERMIT"])
def test_unknown_primitive_values_are_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        PrimitiveType(value)


@pytest.mark.parametrize("primitive", [PrimitiveType.ERC721_PERMIT, PrimitiveType.PERMIT2])
def test_finding_with_new_primitive_type_round_trips(primitive: PrimitiveType) -> None:
    finding = CryptographicFinding(
        file_path="A.sol",
        line_number=3,
        primitive_type=primitive,
        usage_category=UsageCategory.TOKEN_PERMIT,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern="Permit2.",
        sink_line="permit2.permit(owner, single, sig);",
        context_window="permit2.permit(owner, single, sig);\n",
    )
    restored = CryptographicFinding.model_validate_json(finding.model_dump_json())
    assert restored == finding
    assert restored.primitive_type is primitive
    report = AuditReport(findings=[finding])
    assert AuditReport.model_validate_json(report.model_dump_json()) == report


@pytest.mark.parametrize(
    ("primitive", "note_id", "must_mention"),
    [
        (PrimitiveType.ERC721_PERMIT, "note-erc721-permit-general", "v, r and s"),
        (PrimitiveType.PERMIT2, "note-permit2-general", "ERC-1271"),
        (PrimitiveType.ERC2612_PERMIT, "note-erc2612-permit-general", "DAI-style"),
    ],
)
def test_primitive_types_have_reference_notes(
    primitive: PrimitiveType, note_id: str, must_mention: str
) -> None:
    context = retrieve_reference_notes(primitive)
    assert context.notes_attached is True
    assert context.note_ids == [note_id]
    note = next(note for note in load_reference_notes() if note.note_id == note_id)
    assert note.primitive is primitive
    assert must_mention in note.text
    assert "secp256k1" in note.text


def test_scan_only_report_carries_the_new_primitive_types(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    function f() external {\n"
        f"        dai.permit({DAI_ARGS});\n"
        f"        nft.permit({ERC721_ARGS});\n"
        f"        permit2.permitTransferFrom({TRANSFER_ARGS});\n"
        "    }\n"
        "}\n"
    )
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    report = build_scan_only_report(scan_solidity_file(str(path)))
    assert [finding.primitive_type for finding in report.findings] == [
        PrimitiveType.ERC2612_PERMIT,
        PrimitiveType.ERC721_PERMIT,
        PrimitiveType.PERMIT2,
    ]
    for finding in report.findings:
        assert validate_finding_against_source(finding, source).is_valid
