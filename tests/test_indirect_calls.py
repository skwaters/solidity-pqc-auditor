"""ERC-1271 and ERC-2612 permit calls are reported as indirect signature dependencies."""

from __future__ import annotations

from pathlib import Path

import pytest

from llm.classifier import ModelRouterConfig, map_matched_pattern_to_primitive, select_model
from llm.reference_notes import load_reference_notes, retrieve_reference_notes
from pipeline.audit import build_scan_only_report
from scanner.indirect_calls import (
    INDIRECT_RULES,
    EncodedCall,
    find_indirect_signature_calls,
    indirect_patterns,
    low_level_call_arguments,
)
from scanner.sink_scanner import prepare_source_for_scan, scan_solidity_file
from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)

GOLDEN = Path(__file__).resolve().parents[1] / "evals" / "golden_dataset"

PERMIT_ARGS = "owner, spender, value, deadline, v, r, s"


def _scan(tmp_path: Path, source: str) -> list[tuple[int, str]]:
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def _contract(body: str) -> str:
    return (
        "contract A {\n"
        "    function f(address signer, bytes32 hash, bytes memory sig) external {\n"
        f"        {body}\n"
        "    }\n"
        "}\n"
    )


# --- ERC-1271 -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        "bytes4 magic = IERC1271(signer).isValidSignature(hash, sig);",
        "bytes4 magic = wallet.isValidSignature(hash, sig);",
        "bytes4 magic = ISignatureValidator(signer) . isValidSignature (hash, sig);",
        "require(IERC1271(signer).isValidSignature(hash, sig) == 0x1626ba7e);",
        "try IERC1271(signer).isValidSignature(hash, sig) returns (bytes4 m) { m; } catch {}",
        "bytes4 magic = this.isValidSignature(hash, sig);",
        "bytes4 magic = registry.wallet.isValidSignature(hash, sig);",
        "bytes memory data = abi.encodeCall(IERC1271.isValidSignature, (hash, sig));",
        "bytes memory data = abi . encodeCall ( IERC1271 . isValidSignature , (hash, sig));",
        "bytes memory data = abi.encodeCall(interfaces.IERC1271.isValidSignature, (hash, sig));",
        "bytes memory d = abi.encodeWithSelector(IERC1271.isValidSignature.selector, hash, sig);",
    ],
)
def test_erc1271_call_is_reported(tmp_path: Path, call: str) -> None:
    assert _scan(tmp_path, _contract(call)) == [(3, "isValidSignature")]


def test_encoded_erc1271_call_spanning_lines_cites_the_low_level_call_line(tmp_path: Path) -> None:
    """Until issue #121 this was reported on line 4, where the function name is."""
    source = _contract(
        "(bool success, bytes memory result) = signer.staticcall(\n"
        "            abi.encodeCall(IERC1271.isValidSignature, (hash, sig))\n"
        "        );"
    )
    assert _scan(tmp_path, source) == [(3, "isValidSignature")]


def test_encoded_call_with_one_argument_per_line_cites_the_low_level_call_line(
    tmp_path: Path,
) -> None:
    """Regression for issue #121: the finding was two lines below the ``staticcall(`` line."""
    source = _contract(
        "(bool success, bytes memory result) = signer.staticcall(\n"
        "            abi.encodeWithSelector(\n"
        "                IERC1271.isValidSignature.selector,\n"
        "                hash,\n"
        "                sig\n"
        "            )\n"
        "        );\n"
        "        return (success &&\n"
        "            abi.decode(result, (bytes32)) ==\n"
        "            bytes32(IERC1271.isValidSignature.selector));"
    )
    assert _scan(tmp_path, source) == [(3, "isValidSignature")]


ENCODED_ERC1271 = [
    "abi.encodeCall(IERC1271.isValidSignature, (hash, sig))",
    "abi.encodeWithSelector(IERC1271.isValidSignature.selector, hash, sig)",
    "abi.encodeWithSelector(0x1626ba7e, hash, sig)",
    "abi.encodeWithSelector(bytes4(0x1626ba7e), hash, sig)",
    'abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, sig)',
    "abi\n            .encodeCall(IERC1271.isValidSignature, (hash, sig))",
]


@pytest.mark.parametrize("encoded", ENCODED_ERC1271)
@pytest.mark.parametrize("keyword", ["staticcall", "call", "delegatecall"])
def test_encoded_call_sent_by_a_low_level_call_cites_the_keyword_line(
    tmp_path: Path, keyword: str, encoded: str
) -> None:
    source = _contract(f"(bool ok, ) = signer.{keyword}(\n            {encoded}\n        );")
    assert _scan(tmp_path, source) == [(3, "isValidSignature")]


@pytest.mark.parametrize("encoded", ENCODED_ERC1271)
def test_encoded_call_kept_in_a_variable_cites_the_function_name_line(
    tmp_path: Path, encoded: str
) -> None:
    last_line = 3 + encoded.count("\n") + 1
    source = _contract(
        f"bytes memory data =\n            {encoded};\n"
        "        (bool ok, ) = signer.staticcall(data);"
    )
    assert _scan(tmp_path, source) == [(last_line, "isValidSignature")]


@pytest.mark.parametrize(
    "opening",
    [
        "signer.call{gas: 5000}(",
        "signer.call{value: 0, gas: gasleft()}(",
        "signer.call { gas: 5000 } (",
        "signer . staticcall (",
        "payable(signer).call{value: msg.value}(",
        "signer.call{value: f({a: 1})}(",
    ],
)
def test_call_options_and_spacing_do_not_change_the_cited_line(
    tmp_path: Path, opening: str
) -> None:
    source = _contract(
        f"(bool ok, ) = {opening}\n"
        "            abi.encodeCall(IERC1271.isValidSignature, (hash, sig))\n"
        "        );"
    )
    assert _scan(tmp_path, source) == [(3, "isValidSignature")]


def test_the_cited_line_is_the_one_with_the_call_keyword(tmp_path: Path) -> None:
    source = _contract(
        "(bool ok, ) = signer\n"
        "            .staticcall\n"
        "            {gas: 5000}\n"
        "            (\n"
        "                abi.encodeCall(IERC1271.isValidSignature, (hash, sig))\n"
        "            );"
    )
    assert _scan(tmp_path, source) == [(4, "isValidSignature")]


@pytest.mark.parametrize(
    "opening",
    [
        # The encoder is inside another expression, not the call's own argument.
        "signer.staticcall(bytes.concat(",
        "signer.staticcall((",
        # Not a low-level call.
        "Address.functionStaticCall(signer,",
        "signer.functionStaticCall(",
        "signer.callback(",
        "signer.safecall(",
        "signer.staticcalls(",
        "staticcall(",
        "call(",
        "signer.transfer(",
        # Options that are not followed by an argument list.
        "signer.call{gas: 5000}[",
    ],
)
def test_encoded_call_that_no_low_level_call_sends_cites_the_function_name_line(
    tmp_path: Path, opening: str
) -> None:
    closing = ")" * opening.count("(") + "]" * opening.count("[")
    source = _contract(
        f"x = {opening}\n"
        "            abi.encodeCall(IERC1271.isValidSignature, (hash, sig))\n"
        f"        {closing};"
    )
    assert _scan(tmp_path, source) == [(4, "isValidSignature")]


@pytest.mark.parametrize(
    ("encoded", "pattern"),
    [
        (f"abi.encodeWithSelector(IERC20Permit.permit.selector, {PERMIT_ARGS})", "permit"),
        (f"abi.encodeCall(IERC20Permit.permit, ({PERMIT_ARGS}))", "permit"),
        ("abi.encodeCall(INft.permit, (spender, tokenId, deadline, v, r, s))", "ERC721.permit"),
        ("abi.encodeCall(IPermit2.permit, (owner, permitSingle, sig))", "Permit2."),
    ],
)
def test_encoded_permit_sent_by_a_low_level_call_cites_the_keyword_line(
    tmp_path: Path, encoded: str, pattern: str
) -> None:
    source = _contract(f"(bool ok, ) = address(token).call(\n            {encoded}\n        );")
    assert _scan(tmp_path, source) == [(3, pattern)]


def test_encoded_call_sent_on_one_line_is_reported_once(tmp_path: Path) -> None:
    call = "signer.staticcall(abi.encodeCall(IERC1271.isValidSignature, (hash, sig)));"
    assert _scan(tmp_path, _contract(call)) == [(3, "isValidSignature")]


def test_sent_and_stored_encoded_calls_are_each_cited_on_their_own_line(tmp_path: Path) -> None:
    source = _contract(
        "signer.staticcall(\n"
        "            abi.encodeCall(IERC1271.isValidSignature, (hash, sig))\n"
        "        );\n"
        "        bytes memory data =\n"
        "            abi.encodeCall(IERC1271.isValidSignature, (hash, sig));\n"
        "        other.call(\n"
        "            abi.encodeWithSelector(0x1626ba7e, hash, sig)\n"
        "        );"
    )
    assert _scan(tmp_path, source) == [
        (3, "isValidSignature"),
        (7, "isValidSignature"),
        (8, "isValidSignature"),
    ]


def test_low_level_call_in_a_comment_does_not_move_the_cited_line(tmp_path: Path) -> None:
    source = _contract(
        "bytes memory data = /* signer.staticcall( */\n"
        "            abi.encodeCall(IERC1271.isValidSignature, (hash, sig));"
    )
    assert _scan(tmp_path, source) == [(4, "isValidSignature")]


def test_encoded_signature_call_needs_the_readable_source_wherever_it_is_cited() -> None:
    readable = 'x.staticcall(\n abi.encodeWithSignature("isValidSignature(bytes32,bytes)", h, s));'
    prepared = prepare_source_for_scan(readable)
    assert find_indirect_signature_calls(prepared) == []
    assert find_indirect_signature_calls(prepared, readable) == [(0, "isValidSignature")]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("", {}),
        ("a.staticcall(data)", {13: 2}),
        ("a.call(data)", {7: 2}),
        ("a.delegatecall(data)", {15: 2}),
        ("a . call ( data )", {11: 4}),
        ("a.call(\n\t data)", {10: 2}),
        ("a.call{gas: 1}(data)", {15: 2}),
        ("a.call{gas: 1} (  data)", {18: 2}),
        ("a.call{value: f({b: 1})}(data)", {25: 2}),
        ("a.call(x); b.staticcall(y)", {7: 2, 24: 13}),
        # The argument starts where the text ends.
        ("a.call(", {7: 2}),
        ("a.call(   ", {10: 2}),
        # Options that never close, or that no argument list follows.
        ("a.call{gas: 1", {}),
        ("a.call{gas: 1}", {}),
        ("a.call{gas: 1} ", {}),
        ("a.call{gas: 1};", {}),
        ("a.call{gas: 1}[0]", {}),
        # Not low-level calls.
        ("call(data)", {}),
        ("a.callback(data)", {}),
        ("a.mycall(data)", {}),
        ("a.staticcall", {}),
        ("a.staticcall;", {}),
    ],
)
def test_low_level_call_arguments(source: str, expected: dict[int, int]) -> None:
    assert low_level_call_arguments(source) == expected


def test_low_level_call_arguments_in_a_long_text_use_the_same_offsets() -> None:
    """A text past the direct-scan length is read through the bracket map."""
    padding = "uint256 x;\n" * 100
    source = padding + "a.call{value: f({b: 1})}(data); a.call{gas: 1"
    start = len(padding)
    assert low_level_call_arguments(source) == {start + 25: start + 2}


def test_encoded_call_is_immutable() -> None:
    call = EncodedCall(encoder=3, name=9)
    assert (call.encoder, call.name) == (3, 9)
    with pytest.raises(AttributeError):
        call.name = 1  # type: ignore[misc]


def test_tracked_openzeppelin_signature_checker_is_cited_on_its_staticcall_line() -> None:
    path = (
        GOLDEN.parents[1]
        / "corpus"
        / "sources"
        / "openzeppelin-contracts"
        / "69c8def5f222ff96f2b5beff05dfba996368aa79"
        / "SignatureChecker.sol"
    )
    found = {
        int(sink["line_number"]): str(sink["sink_line"]).strip()
        for sink in scan_solidity_file(str(path))
        if sink["matched_pattern"] == "isValidSignature"
    }
    assert found == {43: "(bool success, bytes memory result) = signer.staticcall("}


def test_erc1271_call_spanning_lines_cites_the_function_name_line(tmp_path: Path) -> None:
    source = _contract("bytes4 magic = IERC1271(signer)\n            .isValidSignature(hash, sig);")
    assert _scan(tmp_path, source) == [(4, "isValidSignature")]


@pytest.mark.parametrize(
    "body",
    [
        # Selector references and comparisons.
        "bytes4 magic = IERC1271.isValidSignature.selector;",
        "bool ok = magic == IERC1271.isValidSignature.selector;",
        "bool ok = bytes32(result) == bytes32(IERC1271.isValidSignature.selector);",
        # Internal calls.
        "bool ok = _isValidSignature(hash, sig);",
        "bytes4 magic = isValidSignature(hash, sig);",
        "bytes4 magic = super.isValidSignature(hash, sig);",
        # Other names.
        "bool ok = wallet.isValidSignatureNow(hash, sig);",
        "bool ok = wallet.isValidSignatures(hash, sig);",
        "bool ok = wallet.checkIsValidSignature(hash, sig);",
        # A member reference without a call.
        "function(bytes32, bytes memory) external view returns (bytes4) g = w.isValidSignature;",
        # Encoding a different function.
        "bytes memory data = abi.encodeCall(IERC1271.isValidSignatureNow, (hash, sig));",
        "bytes memory d = abi.encodeWithSelector(IERC20.transfer.selector, signer, 1);",
    ],
)
def test_erc1271_references_that_are_not_external_calls(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _contract(body)) == []


def test_erc1271_declarations_and_implementations_are_not_reported(tmp_path: Path) -> None:
    source = (
        "interface IERC1271 {\n"
        "    function isValidSignature(bytes32 h, bytes memory s) external view returns (bytes4);\n"
        "}\n"
        "contract Wallet is IERC1271 {\n"
        "    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) {\n"
        "        return 0x1626ba7e;\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


# --- ERC-2612 permit ----------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        f"token.permit({PERMIT_ARGS});",
        f"IERC20Permit(token).permit({PERMIT_ARGS});",
        f"IERC20Permit(token) . permit ({PERMIT_ARGS});",
        f"try token.permit({PERMIT_ARGS}) {{}} catch {{}}",
        "token.permit(msg.sender, address(this), amount, deadline, v, r, s);",
        "token.permit(owner, address(router), type(uint256).max, block.timestamp + 1, v, r, s);",
        f"bytes memory d = abi.encodeCall(IERC20Permit.permit, ({PERMIT_ARGS}));",
        f"bytes memory d = abi.encodeWithSelector(IERC20Permit.permit.selector, {PERMIT_ARGS});",
    ],
)
def test_erc2612_permit_call_is_reported(tmp_path: Path, call: str) -> None:
    assert _scan(tmp_path, _contract(call)) == [(3, "permit")]


def test_permit_call_spanning_lines_cites_the_function_name_line(tmp_path: Path) -> None:
    source = _contract(
        "token.permit(\n"
        "            owner,\n"
        "            spender,\n"
        "            value,\n"
        "            deadline,\n"
        "            v,\n"
        "            r,\n"
        "            s\n"
        "        );"
    )
    assert _scan(tmp_path, source) == [(3, "permit")]


@pytest.mark.parametrize(
    "body",
    [
        # Argument counts that no tracked permit has.
        "token.permit();",
        "guard.permit(src, dst, sig);",
        "token.permit(spender, tokenId, deadline, sig);",
        "token.permit(spender, tokenId, deadline, nonce, sig);",
        "token.permit(a, b, c, d, e, f, g, h, i);",
        # Internal calls and other names.
        f"permit({PERMIT_ARGS});",
        f"_permit({PERMIT_ARGS});",
        f"super.permit({PERMIT_ARGS});",
        f"token.permitAll({PERMIT_ARGS});",
        f"token.selfPermit({PERMIT_ARGS});",
        # Selector references.
        "bytes4 sel = IERC20Permit.permit.selector;",
        # Encoded calls with the wrong number of arguments.
        "bytes memory d = abi.encodeCall(IGuard.permit, (src, dst, sig));",
        "bytes memory d = abi.encodeWithSelector(IGuard.permit.selector, src, dst, sig);",
        "bytes memory d = abi.encodeCall(IERC20Permit.permit, permitArguments);",
    ],
)
def test_permit_references_that_are_not_permit_calls(tmp_path: Path, body: str) -> None:
    assert _scan(tmp_path, _contract(body)) == []


def test_permit_declarations_and_implementations_are_not_reported(tmp_path: Path) -> None:
    source = (
        "interface IERC20Permit {\n"
        "    function permit(\n"
        "        address owner, address spender, uint256 value, uint256 deadline,\n"
        "        uint8 v, bytes32 r, bytes32 s\n"
        "    ) external;\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_indirect_calls_in_comments_and_strings_are_ignored(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        f"    // token.permit({PERMIT_ARGS});\n"
        "    /* IERC1271(signer).isValidSignature(hash, sig); */\n"
        "    function f() external pure returns (string memory) {\n"
        f'        return "token.permit({PERMIT_ARGS}) w.isValidSignature(hash, sig)";\n'
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_unbalanced_call_does_not_raise(tmp_path: Path) -> None:
    assert (
        _scan(tmp_path, "contract A { function f() external { token.permit(owner, spender\n") == []
    )
    assert _scan(tmp_path, "contract A { function f() external { w.isValidSignature(hash\n") == []


def test_both_indirect_calls_on_one_line_follow_rule_order(tmp_path: Path) -> None:
    source = _contract(f"token.permit({PERMIT_ARGS}); w.isValidSignature(hash, sig);")
    assert _scan(tmp_path, source) == [(3, "isValidSignature"), (3, "permit")]


def test_same_indirect_call_twice_on_one_line_is_reported_once(tmp_path: Path) -> None:
    source = _contract("a.isValidSignature(hash, sig); b.isValidSignature(hash, sig);")
    assert _scan(tmp_path, source) == [(3, "isValidSignature")]


def test_direct_and_indirect_sinks_on_one_line_are_both_reported(tmp_path: Path) -> None:
    source = _contract(
        "bool ok = ecrecover(hash, v, r, s) == signer || "
        "IERC1271(signer).isValidSignature(hash, sig) == 0x1626ba7e;"
    )
    assert _scan(tmp_path, source) == [(3, "ecrecover"), (3, "isValidSignature")]


# --- Module, schema, mapping and notes ----------------------------------------------


def test_find_indirect_signature_calls_returns_zero_based_lines_in_order() -> None:
    source = prepare_source_for_scan(
        _contract(f"token.permit({PERMIT_ARGS});\n        w.isValidSignature(hash, sig);")
    )
    assert find_indirect_signature_calls(source) == [(2, "permit"), (3, "isValidSignature")]


def test_find_indirect_signature_calls_on_empty_source() -> None:
    assert find_indirect_signature_calls("") == []


def test_indirect_rules_are_well_formed() -> None:
    assert indirect_patterns() == (
        "isValidSignature",
        "permit",
        "ERC721.permit",
        "Permit2.",
        "validateUserOp",
        "validatePaymasterUserOp",
        "validateSignatures",
    )
    for rule in INDIRECT_RULES:
        assert rule.pattern and rule.function
        assert rule.argument_counts is None or min(rule.argument_counts) > 0


@pytest.mark.parametrize(
    ("pattern", "primitive"),
    [
        ("isValidSignature", PrimitiveType.ERC1271),
        ("permit", PrimitiveType.ERC2612_PERMIT),
    ],
)
def test_indirect_pattern_maps_to_its_primitive(pattern: str, primitive: PrimitiveType) -> None:
    assert map_matched_pattern_to_primitive(pattern) is primitive


@pytest.mark.parametrize("pattern", ["isValidSignature(", ".permit", "Permit", "ERC1271", ""])
def test_near_miss_patterns_are_rejected(pattern: str) -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        map_matched_pattern_to_primitive(pattern)


def test_indirect_patterns_route_to_a_model() -> None:
    router = ModelRouterConfig()
    for pattern in indirect_patterns():
        assert select_model(pattern, "token.permit(a, b, c, d, v, r, s);", router) == (
            router.fast_model
        )
        assert select_model(pattern, "assembly { pop(staticcall(g, a, 0, 0, 0, 0)) }", router) == (
            router.reasoning_model
        )


def test_new_primitive_types_have_stable_values() -> None:
    assert PrimitiveType.ERC1271.value == "ERC1271"
    assert PrimitiveType.ERC2612_PERMIT.value == "ERC2612_PERMIT"
    assert PrimitiveType("ERC1271") is PrimitiveType.ERC1271
    assert PrimitiveType("ERC2612_PERMIT") is PrimitiveType.ERC2612_PERMIT


@pytest.mark.parametrize("primitive", [PrimitiveType.ERC1271, PrimitiveType.ERC2612_PERMIT])
def test_finding_with_new_primitive_type_round_trips(primitive: PrimitiveType) -> None:
    finding = CryptographicFinding(
        file_path="A.sol",
        line_number=3,
        primitive_type=primitive,
        usage_category=UsageCategory.TOKEN_PERMIT,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern="permit",
        sink_line="token.permit(a, b, c, d, v, r, s);",
        context_window="token.permit(a, b, c, d, v, r, s);\n",
    )
    restored = CryptographicFinding.model_validate_json(finding.model_dump_json())
    assert restored == finding
    assert restored.primitive_type is primitive
    report = AuditReport(findings=[finding])
    assert AuditReport.model_validate_json(report.model_dump_json()) == report


@pytest.mark.parametrize("value", ["erc1271", "ERC-1271", "ERC2612", "PERMIT", ""])
def test_unknown_primitive_values_are_still_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        PrimitiveType(value)


@pytest.mark.parametrize(
    ("primitive", "note_id", "must_mention"),
    [
        (PrimitiveType.ERC1271, "note-erc1271-general", "signer contract"),
        (PrimitiveType.ERC2612_PERMIT, "note-erc2612-permit-general", "secp256k1"),
    ],
)
def test_new_primitive_types_have_reference_notes(
    primitive: PrimitiveType, note_id: str, must_mention: str
) -> None:
    context = retrieve_reference_notes(primitive)
    assert context.notes_attached is True
    assert context.note_ids == [note_id]
    note = next(note for note in load_reference_notes() if note.note_id == note_id)
    assert note.primitive is primitive
    assert must_mention in note.text


def test_every_primitive_type_has_a_general_reference_note() -> None:
    covered = {
        note.primitive
        for note in load_reference_notes()
        if note.usage_category is None and note.primitive is not None
    }
    assert covered == set(PrimitiveType)


def test_scan_only_report_carries_the_new_primitive_types(tmp_path: Path) -> None:
    path = tmp_path / "Case.sol"
    path.write_text(
        _contract(f"token.permit({PERMIT_ARGS});\n        w.isValidSignature(hash, sig);"),
        encoding="utf-8",
    )
    report = build_scan_only_report(scan_solidity_file(str(path)))
    assert [finding.primitive_type for finding in report.findings] == [
        PrimitiveType.ERC2612_PERMIT,
        PrimitiveType.ERC1271,
    ]


def test_golden_safe_reports_its_erc1271_owner_check() -> None:
    """Documented new golden finding: Safe validates contract owners through ERC-1271."""
    sinks = scan_solidity_file(str(GOLDEN / "Safe.sol"))
    indirect = [sink for sink in sinks if sink["matched_pattern"] == "isValidSignature"]
    assert len(indirect) == 1
    assert "ISignatureValidator(currentOwner).isValidSignature(" in str(indirect[0]["sink_line"])
    assert [sink["matched_pattern"] for sink in sinks].count("ecrecover") == 2


def test_golden_declarations_stay_unreported() -> None:
    for name, expected in (
        ("CompatibilityFallbackHandler.sol", ["ecrecover"]),
        ("ERC20Permit.sol", ["ECDSA."]),
        ("ERC20.sol", []),
    ):
        sinks = scan_solidity_file(str(GOLDEN / name))
        assert [sink["matched_pattern"] for sink in sinks] == expected
