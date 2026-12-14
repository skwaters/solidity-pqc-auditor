"""The calls an ERC-4337 EntryPoint makes to have a user operation approved are reported."""

from __future__ import annotations

import time

import pytest

from deployed.survey import ACCEPTING, UNSETTLED
from llm.classifier import ModelRouterConfig, map_matched_pattern_to_primitive, select_model
from llm.reference_notes import load_reference_notes, retrieve_reference_notes
from pipeline.audit import build_scan_only_report
from pipeline.sink_catalog import build_sink_catalog
from scanner import signer_support
from scanner.indirect_calls import INDIRECT_RULES, find_indirect_signature_calls
from scanner.lexer import prepare_source_for_scan
from scanner.signature_functions import (
    ERC4337_ACCOUNT_PATTERN,
    ERC4337_AGGREGATOR_PATTERN,
    ERC4337_PAYMASTER_PATTERN,
    PATTERN_BY_SELECTOR,
    SIGNATURE_FUNCTIONS,
)
from scanner.signer_support import (
    ASKED,
    CALLEE,
    CALLEE_DECIDES,
    CONTRACT_ONLY,
    EITHER,
    KEY_ONLY,
    KEY_OR_CONTRACT,
    LABEL_KINDS,
    NOT_REACHED,
    assess_signer_support,
    line_kind,
)
from scanner.sink_scanner import scan_solidity_source, scanner_patterns
from scanner.source_set import scan_deployed_source_set
from schemas.audit_schema import (
    MAX_SIGNER_NOTE_CHARS,
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
)
from tests.keccak import selector

TIME_BUDGET_SECONDS = 5.0

ACCOUNT = "validateUserOp"
PAYMASTER = "validatePaymasterUserOp"
AGGREGATOR = "validateSignatures"

V06 = "(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"
V07 = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"


def _contract(body: str) -> str:
    return (
        "contract A {\n"
        "    function f(address sender, bytes32 hash, uint256 funds) external {\n"
        f"        {body}\n"
        "    }\n"
        "}\n"
    )


def _scan(source: str) -> list[tuple[int, str]]:
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_source(source)
    ]


def _answers(source: str) -> list[tuple[int, str, str]]:
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]), str(sink["signer_support"]))
        for sink in scan_solidity_source(source)
    ]


# --- The three calls, in each written form -------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        "IAccount(sender).validateUserOp(op, hash, funds);",
        "uint256 d = account.validateUserOp(op, hash, 0);",
        "IAccount(sender) . validateUserOp (op, hash, funds);",
        "IAccount(sender).validateUserOp{gas: limit}(op, hash, funds);",
        "IAccount(sender).validateUserOp { gas : limit } (op, hash, funds);",
        "IAccount(sender).validateUserOp{gas: limit, value: 0}(op, hash, funds);",
        "IAccount(sender).validateUserOp{gas: limits[i].verification}(op, hash, funds);",
        "try IAccount(sender).validateUserOp{gas: g}(op, hash, funds) returns (uint256 v) {} "
        "catch {}",
        "uint256 d = wallets.account.validateUserOp(op, hash, funds);",
        "uint256 d = this.validateUserOp(op, hash, funds);",
        "bytes memory c = abi.encodeCall(IAccount.validateUserOp, (op, hash, funds));",
        "bytes memory c = abi.encodeWithSelector(IAccount.validateUserOp.selector, op, hash, 0);",
        "bytes memory c = abi.encodeWithSelector(0x3a871cdd, op, hash, funds);",
        "bytes memory c = abi.encodeWithSelector(bytes4(0x19822f7c), op, hash, funds);",
        f'bytes memory c = abi.encodeWithSignature("validateUserOp({V06},bytes32,uint256)", op);',
        f'bytes memory c = abi.encodeWithSignature("validateUserOp({V07},bytes32,uint256)", op);',
    ],
)
def test_account_call_is_reported(call: str) -> None:
    assert _scan(_contract(call)) == [(3, ACCOUNT)]


@pytest.mark.parametrize(
    "call",
    [
        "IPaymaster(pm).validatePaymasterUserOp(op, hash, cost);",
        "IPaymaster(pm).validatePaymasterUserOp{gas: g}(op, hash, cost);",
        "try IPaymaster(pm).validatePaymasterUserOp{gas : g}(op, hash, cost) returns "
        "(bytes memory c, uint256 v) {} catch {}",
        "bytes memory c = abi.encodeCall(IPaymaster.validatePaymasterUserOp, (op, hash, cost));",
        "bytes memory c = abi.encodeWithSelector(0xf465c77e, op, hash, cost);",
        "bytes memory c = abi.encodeWithSelector(0x52b7512c, op, hash, cost);",
        f'abi.encodeWithSignature("validatePaymasterUserOp({V07},bytes32,uint256)", op, h, c);',
    ],
)
def test_paymaster_call_is_reported(call: str) -> None:
    assert _scan(_contract(call)) == [(3, PAYMASTER)]


@pytest.mark.parametrize(
    "call",
    [
        "aggregator.validateSignatures(ops, signature);",
        "try aggregator.validateSignatures(ops, opa.signature) {} catch { revert Failed(); }",
        "IAggregator(found).validateSignatures(ops, signature);",
        "opa.aggregator.validateSignatures(ops, opa.signature);",
        "AGGREGATOR.validateSignatures{gas: g}(ops, signature);",
        "blsAggregator.validateSignatures(ops, signature);",
        "bytes memory c = abi.encodeCall(IAggregator.validateSignatures, (ops, signature));",
        "abi.encodeWithSelector(IAggregator.validateSignatures.selector, ops, signature);",
        "bytes memory c = abi.encodeWithSelector(0xe3563a4f, ops, signature);",
        "bytes memory c = abi.encodeWithSelector(0x2dd81133, ops, signature);",
        f'abi.encodeWithSignature("validateSignatures({V07}[],bytes)", ops, signature);',
    ],
)
def test_aggregator_call_is_reported(call: str) -> None:
    assert _scan(_contract(call)) == [(3, AGGREGATOR)]


def test_call_is_cited_on_the_line_of_its_name_when_options_span_lines() -> None:
    source = _contract(
        "try\n"
        "            IAccount(sender).validateUserOp{\n"
        "                gas: verificationGasLimit\n"
        "            }(op, hash, funds)\n"
        "        returns (uint256 v) {} catch {}"
    )
    assert _scan(source) == [(4, ACCOUNT)]


def test_encoded_call_sent_from_assembly_is_cited_where_it_is_encoded() -> None:
    """The shape of EntryPoint v0.8, which encodes the call and sends it in assembly."""
    source = _contract(
        "bytes memory callData = abi.encodeCall(IAccount.validateUserOp, (op, hash, funds));\n"
        "        assembly {\n"
        "            ok := call(gasLimit, sender, 0, add(callData, 0x20), mload(callData), 0, 32)\n"
        "        }"
    )
    assert _scan(source) == [(3, ACCOUNT)]


def test_encoded_call_sent_by_a_low_level_call_is_cited_on_the_call_line() -> None:
    source = _contract(
        "(bool ok, ) = sender.call{gas: g}(\n"
        "            abi.encodeCall(IAccount.validateUserOp, (op, hash, funds))\n"
        "        );"
    )
    assert _scan(source) == [(3, ACCOUNT)]


@pytest.mark.parametrize(
    ("selector_hex", "pattern"),
    [
        ("0x3a871cdd", ACCOUNT),
        ("0x19822f7c", ACCOUNT),
        ("0xf465c77e", PAYMASTER),
        ("0x52b7512c", PAYMASTER),
        ("0xe3563a4f", AGGREGATOR),
        ("0x2dd81133", AGGREGATOR),
    ],
)
def test_selector_stored_in_assembly_before_a_call_is_reported(
    selector_hex: str, pattern: str
) -> None:
    source = _contract(
        "assembly {\n"
        "            let m := mload(0x40)\n"
        f"            mstore(m, shl(224, {selector_hex}))\n"
        "            ok := call(gas(), sender, 0, m, 0x64, 0x00, 0x20)\n"
        "        }"
    )
    assert _scan(source) == [(6, pattern)]


def test_all_three_calls_of_an_entry_point_are_reported_in_source_order() -> None:
    source = (
        "contract EntryPoint {\n"
        "    function handleAggregatedOps(Ops[] calldata all) external {\n"
        "        try aggregator.validateSignatures(ops, opa.signature) {} catch {}\n"
        "        IAccount(sender).validateUserOp{gas: g}(op, hash, funds);\n"
        "        IPaymaster(pm).validatePaymasterUserOp{gas: g}(op, hash, cost);\n"
        "    }\n"
        "}\n"
    )
    assert _scan(source) == [(3, AGGREGATOR), (4, ACCOUNT), (5, PAYMASTER)]


# --- Call options on the rules that were there before ---------------------------------------------


@pytest.mark.parametrize(
    ("call", "pattern"),
    [
        ("IERC1271(signer).isValidSignature{gas: 50000}(hash, sig);", "isValidSignature"),
        ("wallet.isValidSignature { gas: g } (hash, sig);", "isValidSignature"),
        ("token.permit{gas: g}(owner, spender, value, deadline, v, r, s);", "permit"),
        ("nft.permit{gas: g}(spender, tokenId, deadline, v, r, s);", "ERC721.permit"),
        ("permit2.permit{gas: g}(owner, single, sig);", "Permit2."),
        ("p.permitTransferFrom{gas: g}(permit, details, owner, sig);", "Permit2."),
    ],
)
def test_call_options_are_stepped_over_for_every_rule(call: str, pattern: str) -> None:
    assert _scan(_contract(call)) == [(3, pattern)]


def test_argument_count_is_read_after_the_options_not_from_them() -> None:
    """Options with seven entries are not a seven-argument permit."""
    call = "token.permit{a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7}(owner, spender);"
    assert _scan(_contract(call)) == []


# --- What is not reported ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # An ERC-7579 validator module takes two arguments: a different hand-off.
        "IValidator(module).validateUserOp(op, hash);",
        "IAccount(sender).validateUserOp(op, hash, funds, extra);",
        "IAccount(sender).validateUserOp();",
        "IAccount(sender).validateUserOp(op);",
        "IPaymaster(pm).validatePaymasterUserOp(op, hash);",
        "IPaymaster(pm).validatePaymasterUserOp(op, hash, cost, extra);",
        "aggregator.validateSignatures(ops);",
        "aggregator.validateSignatures(ops, signature, extra);",
        # Internal calls.
        "super.validateUserOp(op, hash, funds);",
        "validateUserOp(op, hash, funds);",
        "_validateUserOp(op, hash, funds);",
        "super.validatePaymasterUserOp(op, hash, cost);",
        "_validateSignatures(ops, signature);",
        # The name without a call.
        "bytes4 s = IAccount.validateUserOp.selector;",
        "bytes4 s = this.validateUserOp.selector;",
        "bool same = msg.sig == IAccount.validateUserOp.selector;",
        "bytes4 s = IAggregator.validateSignatures.selector;",
        # Near names.
        "IAccount(sender).validateUserOps(op, hash, funds);",
        "IAccount(sender).validateUserOperation(op, hash, funds);",
        "IAccount(sender).xvalidateUserOp(op, hash, funds);",
        "aggregator.validateSignature(ops, signature);",
        "aggregator.aggregateSignatures(ops);",
        "aggregator.validateUserOpSignature(op);",
        # A two-argument check of another protocol is not an ERC-4337 aggregator.
        "verifier.validateSignatures(hash, signatures);",
        "weightedMultisig.validateSignatures(hash, signatures);",
        "IAxelarAuth(auth).validateSignatures(hash, signatures);",
        "bytes memory c = abi.encodeCall(IAuth.validateSignatures, (hash, signatures));",
        # Encoded with the wrong number of arguments.
        "bytes memory c = abi.encodeCall(IAccount.validateUserOp, (op, hash));",
        "bytes memory c = abi.encodeWithSelector(IAccount.validateUserOp.selector, op, hash);",
        # A selector or signature that is not one of the six.
        "bytes memory c = abi.encodeWithSelector(0x3a871cde, op, hash, funds);",
        'abi.encodeWithSignature("validateUserOp(bytes,bytes32,uint256)", op, hash, funds);',
        'abi.encodeWithSignature("validateSignatures(bytes32,bytes)", hash, signature);',
    ],
)
def test_references_that_are_not_these_calls(body: str) -> None:
    assert _scan(_contract(body)) == []


@pytest.mark.parametrize(
    "body",
    [
        "IAccount(sender).validateUserOp{gas: limit (op, hash, funds);",
        "IAccount(sender).validateUserOp{gas: limit};",
        "IAccount(sender).validateUserOp{gas: limit} other;",
        "IAccount(sender).validateUserOp{gas: limit}",
        "IAccount(sender).validateUserOp{",
        "IAccount(sender).validateUserOp{gas: limit}{value: 0}(op, hash, funds);",
        "wallet.isValidSignature{gas: g (hash, sig);",
        "wallet.isValidSignature{gas: g};",
        "aggregator.validateSignatures{gas: g}[ops, signature];",
    ],
)
def test_options_that_do_not_close_or_lead_to_no_arguments_are_not_a_call(body: str) -> None:
    assert _scan(_contract(body)) == []
    assert _scan("contract A { function f() external { " + body) == []


def test_declarations_and_implementations_are_not_reported() -> None:
    source = (
        "interface IAccount {\n"
        "    function validateUserOp(Op calldata op, bytes32 h, uint256 f) external "
        "returns (uint256);\n"
        "}\n"
        "interface IAggregator {\n"
        "    function validateSignatures(Op[] calldata ops, bytes calldata s) external view;\n"
        "}\n"
        "contract Wallet is IAccount {\n"
        "    function validateUserOp(Op calldata op, bytes32 h, uint256 f) external "
        "returns (uint256) {\n"
        "        return _validateSignature(op, h);\n"
        "    }\n"
        "}\n"
        "contract Paymaster {\n"
        "    function validatePaymasterUserOp(Op calldata op, bytes32 h, uint256 c) external "
        "returns (bytes memory, uint256) {\n"
        "        return _validatePaymasterUserOp(op, h, c);\n"
        "    }\n"
        "}\n"
    )
    assert _scan(source) == []


def test_calls_in_comments_and_strings_are_ignored() -> None:
    source = (
        "contract A {\n"
        "    // IAccount(sender).validateUserOp{gas: g}(op, hash, funds);\n"
        "    /* aggregator.validateSignatures(ops, signature); */\n"
        "    /// @dev calls IPaymaster(pm).validatePaymasterUserOp(op, hash, cost)\n"
        "    function f() external pure returns (string memory) {\n"
        '        return "IAccount(sender).validateUserOp(op, hash, funds)";\n'
        "    }\n"
        "}\n"
    )
    assert _scan(source) == []


def test_a_brace_inside_a_string_does_not_open_or_close_options() -> None:
    source = _contract('IAccount(sender).validateUserOp{gas: f("}")}(op, hash, funds);')
    assert _scan(source) == [(3, ACCOUNT)]


def test_same_call_twice_on_one_line_is_reported_once() -> None:
    source = _contract("a.validateUserOp(op, h, f); b.validateUserOp{gas: g}(op, h, f);")
    assert _scan(source) == [(3, ACCOUNT)]


def test_find_indirect_signature_calls_gives_zero_based_lines() -> None:
    prepared = prepare_source_for_scan(
        "x.validateUserOp{gas: g}(a, b, c);\n\naggregator.validateSignatures(a, b);\n"
    )
    assert find_indirect_signature_calls(prepared) == [(0, ACCOUNT), (2, AGGREGATOR)]


# --- Hostile and very long input ----------------------------------------------------------------


@pytest.mark.parametrize(
    "piece",
    [
        "x.validateUserOp{",
        "x.validateUserOp{gas: g}",
        "x.validateUserOp{gas: g}(",
        "x.validateUserOp{{{{",
        "aggregator.validateSignatures{a: (",
        "x.isValidSignature{",
        "x.validateUserOp{gas: g}(a, b, c); ",
    ],
)
def test_many_unfinished_calls_are_scanned_in_bounded_time(piece: str) -> None:
    source = "contract A { function f() external { " + piece * 20_000
    start = time.perf_counter()
    scan_solidity_source(source)
    assert time.perf_counter() - start < TIME_BUDGET_SECONDS


def test_very_long_options_are_stepped_over_in_bounded_time() -> None:
    options = ", ".join(f"k{index}: {index}" for index in range(50_000))
    source = _contract(f"IAccount(sender).validateUserOp{{{options}}}(op, hash, funds);")
    start = time.perf_counter()
    assert _scan(source) == [(3, ACCOUNT)]
    assert time.perf_counter() - start < TIME_BUDGET_SECONDS


@pytest.mark.parametrize("line_end", ["\r\n", "\r"])
def test_other_line_ends_give_the_same_lines(line_end: str) -> None:
    source = _contract("IAccount(sender).validateUserOp{gas: g}(op, hash, funds);")
    assert _scan(source.replace("\n", line_end)) == [(3, ACCOUNT)]


# --- Rules, selectors and kinds -------------------------------------------------------------------


def test_the_three_rules_fix_their_argument_counts() -> None:
    rules = {rule.function: rule for rule in INDIRECT_RULES if rule.function.startswith("valid")}
    assert set(rules) == {ACCOUNT, PAYMASTER, AGGREGATOR}
    assert rules[ACCOUNT].argument_counts == frozenset({3})
    assert rules[PAYMASTER].argument_counts == frozenset({3})
    assert rules[AGGREGATOR].argument_counts == frozenset({2})
    assert rules[ACCOUNT].receiver is None and rules[PAYMASTER].receiver is None
    assert (ERC4337_ACCOUNT_PATTERN, ERC4337_PAYMASTER_PATTERN, ERC4337_AGGREGATOR_PATTERN) == (
        ACCOUNT,
        PAYMASTER,
        AGGREGATOR,
    )


@pytest.mark.parametrize(
    "name",
    ["aggregator", "Aggregator", "IAggregator", "blsAggregator", "AGGREGATOR", "_aggregator"],
)
def test_aggregator_receiver_names_that_pass(name: str) -> None:
    (rule,) = [rule for rule in INDIRECT_RULES if rule.function == AGGREGATOR]
    assert rule.receiver is not None and rule.receiver.search(name)


@pytest.mark.parametrize("name", ["", "verifier", "auth", "aggregate", "agg", "IAccount"])
def test_aggregator_receiver_names_that_do_not_pass(name: str) -> None:
    (rule,) = [rule for rule in INDIRECT_RULES if rule.function == AGGREGATOR]
    assert rule.receiver is not None and rule.receiver.search(name) is None


@pytest.mark.parametrize(
    ("signature", "expected", "pattern"),
    [
        (f"validateUserOp({V06},bytes32,uint256)", 0x3A871CDD, ACCOUNT),
        (f"validateUserOp({V07},bytes32,uint256)", 0x19822F7C, ACCOUNT),
        (f"validatePaymasterUserOp({V06},bytes32,uint256)", 0xF465C77E, PAYMASTER),
        (f"validatePaymasterUserOp({V07},bytes32,uint256)", 0x52B7512C, PAYMASTER),
        (f"validateSignatures({V06}[],bytes)", 0xE3563A4F, AGGREGATOR),
        (f"validateSignatures({V07}[],bytes)", 0x2DD81133, AGGREGATOR),
    ],
)
def test_each_selector_is_the_hash_of_its_signature(
    signature: str, expected: int, pattern: str
) -> None:
    assert selector(signature) == expected
    assert PATTERN_BY_SELECTOR[expected] == pattern
    assert any(
        function.signature == signature and function.selector == expected
        for function in SIGNATURE_FUNCTIONS
    )


@pytest.mark.parametrize(
    ("pattern", "primitive", "kind"),
    [
        (ACCOUNT, PrimitiveType.ERC4337_VALIDATION, ASKED),
        (PAYMASTER, PrimitiveType.ERC4337_VALIDATION, ASKED),
        (AGGREGATOR, PrimitiveType.ERC4337_AGGREGATOR, CALLEE),
    ],
)
def test_each_label_has_its_primitive_and_its_kind(
    pattern: str, primitive: PrimitiveType, kind: str
) -> None:
    assert pattern in scanner_patterns()
    assert map_matched_pattern_to_primitive(pattern) is primitive
    assert LABEL_KINDS[pattern] == kind
    assert line_kind(pattern, "anything at all") == kind


@pytest.mark.parametrize(
    "pattern",
    ["validateUserOp(", ".validateUserOp", "ValidateUserOp", "validateUserOps", "ERC4337", ""],
)
def test_near_miss_labels_are_rejected(pattern: str) -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        map_matched_pattern_to_primitive(pattern)
    assert line_kind(pattern, "x.validateUserOp(a, b, c)") is None


def test_the_labels_route_to_a_model() -> None:
    router = ModelRouterConfig()
    for pattern in (ACCOUNT, PAYMASTER, AGGREGATOR):
        assert select_model(pattern, "a.validateUserOp(op, h, f);", router) == router.fast_model
        assert (
            select_model(pattern, "assembly { ok := call(g, a, 0, m, 4, 0, 32) }", router)
            == router.reasoning_model
        )


# --- Schema, catalogue and notes ----------------------------------------------------------------


def test_new_kinds_have_stable_values() -> None:
    assert PrimitiveType.ERC4337_VALIDATION.value == "ERC4337_VALIDATION"
    assert PrimitiveType.ERC4337_AGGREGATOR.value == "ERC4337_AGGREGATOR"
    assert PrimitiveType("ERC4337_VALIDATION") is PrimitiveType.ERC4337_VALIDATION
    assert PrimitiveType("ERC4337_AGGREGATOR") is PrimitiveType.ERC4337_AGGREGATOR


@pytest.mark.parametrize(
    "value", ["erc4337_validation", "ERC4337", "ERC-4337", "ERC4337_PAYMASTER", "ERC4337_ACCOUNT"]
)
def test_values_that_are_not_kinds_are_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        PrimitiveType(value)


def _finding(
    primitive: PrimitiveType, pattern: str, support: SignerSupport
) -> CryptographicFinding:
    return CryptographicFinding(
        file_path="EntryPoint.sol",
        line_number=3,
        primitive_type=primitive,
        usage_category=UsageCategory.AUTH_SIGNER_CHECK,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern=pattern,
        sink_line="IAccount(sender).validateUserOp(op, hash, funds);",
        context_window="IAccount(sender).validateUserOp(op, hash, funds);\n",
        signer_support=support,
        signer_note="A note.",
    )


@pytest.mark.parametrize(
    ("primitive", "pattern", "support"),
    [
        (PrimitiveType.ERC4337_VALIDATION, ACCOUNT, SignerSupport.CONTRACT_ONLY),
        (PrimitiveType.ERC4337_VALIDATION, PAYMASTER, SignerSupport.CONTRACT_ONLY),
        (PrimitiveType.ERC4337_AGGREGATOR, AGGREGATOR, SignerSupport.CALLEE_DECIDES),
    ],
)
def test_finding_of_a_new_kind_round_trips(
    primitive: PrimitiveType, pattern: str, support: SignerSupport
) -> None:
    finding = _finding(primitive, pattern, support)
    restored = CryptographicFinding.model_validate_json(finding.model_dump_json())
    assert restored == finding
    assert restored.primitive_type is primitive
    report = AuditReport(findings=[finding])
    assert AuditReport.model_validate_json(report.model_dump_json()) == report


def test_finding_of_a_new_kind_still_forbids_unknown_fields() -> None:
    payload = _finding(
        PrimitiveType.ERC4337_VALIDATION, ACCOUNT, SignerSupport.CONTRACT_ONLY
    ).model_dump(mode="json")
    payload["entry_point"] = "0x0"
    with pytest.raises(ValueError, match="entry_point"):
        CryptographicFinding.model_validate(payload)


def test_scan_only_report_carries_the_new_kinds() -> None:
    source = (
        "contract EntryPoint {\n"
        "    function handle() external {\n"
        "        aggregator.validateSignatures(ops, signature);\n"
        "        IAccount(sender).validateUserOp{gas: g}(op, hash, funds);\n"
        "    }\n"
        "}\n"
    )
    report = build_scan_only_report(scan_solidity_source(source, file_path="EntryPoint.sol"))
    assert [(f.line_number, f.primitive_type, f.signer_support) for f in report.findings] == [
        (3, PrimitiveType.ERC4337_AGGREGATOR, SignerSupport.CALLEE_DECIDES),
        (4, PrimitiveType.ERC4337_VALIDATION, SignerSupport.CONTRACT_ONLY),
    ]
    assert AuditReport.model_validate_json(report.model_dump_json()) == report


@pytest.mark.parametrize(
    ("primitive", "note_id", "must_mention"),
    [
        (PrimitiveType.ERC4337_VALIDATION, "note-erc4337-validation-general", "validateUserOp"),
        (PrimitiveType.ERC4337_AGGREGATOR, "note-erc4337-aggregator-general", "aggregator"),
    ],
)
def test_new_kinds_have_reference_notes(
    primitive: PrimitiveType, note_id: str, must_mention: str
) -> None:
    context = retrieve_reference_notes(primitive)
    assert context.notes_attached is True
    assert context.note_ids == [note_id]
    note = next(note for note in load_reference_notes() if note.note_id == note_id)
    assert note.primitive is primitive
    assert must_mention in note.text
    assert "post-quantum" in note.text


def test_catalogue_lists_the_new_kinds_with_their_labels() -> None:
    entries = {entry.kind: entry for entry in build_sink_catalog().kinds()}
    assert entries[PrimitiveType.ERC4337_VALIDATION].patterns == [ACCOUNT, PAYMASTER]
    assert entries[PrimitiveType.ERC4337_AGGREGATOR].patterns == [AGGREGATOR]
    assert "validateUserOp" in entries[PrimitiveType.ERC4337_VALIDATION].summary
    assert "validateSignatures" in entries[PrimitiveType.ERC4337_AGGREGATOR].summary


# --- Signer answers: one file ---------------------------------------------------------------------

ACCOUNT_NOTE = (
    "Asks the account contract to approve its own user operation (ERC-4337). Only a "
    "contract can answer: an address with no code cannot be this signer."
)
PAYMASTER_NOTE = (
    "Asks the paymaster contract to approve paying for a user operation (ERC-4337). "
    "Only a contract can answer: an address with no code cannot be this party."
)
AGGREGATOR_NOTE = (
    "Passes the signatures of several user operations to an aggregator contract "
    "(ERC-4337), which decides how to check them."
)


@pytest.mark.parametrize(
    ("call", "pattern", "support", "note"),
    [
        ("IAccount(sender).validateUserOp(op, hash, funds);", ACCOUNT, CONTRACT_ONLY, ACCOUNT_NOTE),
        (
            "IPaymaster(pm).validatePaymasterUserOp{gas: g}(op, hash, cost);",
            PAYMASTER,
            CONTRACT_ONLY,
            PAYMASTER_NOTE,
        ),
        ("aggregator.validateSignatures(ops, sig);", AGGREGATOR, CALLEE_DECIDES, AGGREGATOR_NOTE),
    ],
)
def test_signer_answer_of_each_call_in_one_file(
    call: str, pattern: str, support: str, note: str
) -> None:
    (finding,) = scan_solidity_source(_contract(call))
    assert (finding["matched_pattern"], finding["signer_support"]) == (pattern, support)
    assert finding["signer_note"] == note
    assert len(note) < MAX_SIGNER_NOTE_CHARS


@pytest.mark.parametrize(
    "header",
    [
        "function f() external {",
        "function f() internal {",
        "function f() private {",
        "constructor() {",
        "modifier checked() {",
        "fallback() external {",
    ],
)
def test_account_call_is_contract_only_wherever_it_stands_in_one_file(header: str) -> None:
    """A file on its own has no known entry points, so the call keeps its direct answer."""
    source = f"contract A {{\n    {header}\n        a.validateUserOp(op, h, f);\n    }}\n}}\n"
    assert _answers(source) == [(3, ACCOUNT, CONTRACT_ONLY)]


def test_key_recovery_beside_an_account_call_stays_key_only() -> None:
    """The account approves for itself, so a recovery beside the call is about someone else."""
    source = _contract(
        "require(ecrecover(hash, v, r, s) == bundler);\n"
        "        IAccount(sender).validateUserOp(op, hash, funds);"
    )
    assert _answers(source) == [(3, "ecrecover", KEY_ONLY), (4, ACCOUNT, CONTRACT_ONLY)]


def test_account_call_does_not_stand_in_for_an_erc1271_check() -> None:
    """An ERC-1271 check beside a recovery still makes both key or contract; the call does not."""
    source = _contract(
        "require(ecrecover(hash, v, r, s) == owner);\n"
        "        require(IERC1271(owner).isValidSignature(hash, sig) == MAGIC);\n"
        "        IAccount(sender).validateUserOp(op, hash, funds);"
    )
    assert _answers(source) == [
        (3, "ecrecover", KEY_OR_CONTRACT),
        (4, "isValidSignature", KEY_OR_CONTRACT),
        (5, ACCOUNT, CONTRACT_ONLY),
    ]


def test_answer_does_not_depend_on_the_text_of_the_line() -> None:
    for line in ("", ")", "x.isValidERC1271SignatureNow(h, s)", "ecrecover(h, v, r, s)"):
        assert line_kind(ACCOUNT, line) == ASKED
        assert line_kind(AGGREGATOR, line) == CALLEE


def test_answers_for_findings_passed_in_directly() -> None:
    source = prepare_source_for_scan(
        "contract A {\n    function f() external {\n        x;\n        y;\n        z;\n    }\n}\n"
    )
    answers = assess_signer_support(source, [(2, ACCOUNT), (3, PAYMASTER), (4, AGGREGATOR)])
    assert [answer.support for answer in answers] == [CONTRACT_ONLY, CONTRACT_ONLY, CALLEE_DECIDES]
    assert [answer.note for answer in answers] == [ACCOUNT_NOTE, PAYMASTER_NOTE, AGGREGATOR_NOTE]


def test_permit_note_is_unchanged_by_the_label_words() -> None:
    (finding,) = scan_solidity_source(
        _contract("token.permit(owner, spender, value, deadline, v, r, s);")
    )
    assert finding["signer_support"] == CALLEE_DECIDES
    assert finding["signer_note"] == (
        "Passes v, r and s to another contract, which decides how to check them. "
        "The three values hold one 65-byte signature."
    )


# --- Signer answers: a deployed contract's set ----------------------------------------------------

ENTRY_POINT = (
    "contract EntryPoint {\n"
    "    function handleOps(Op[] calldata ops) external {\n"
    "        _validate(ops[0]);\n"
    "    }\n"
    "    function handleAggregatedOps(Ops[] calldata all) external {\n"
    "        try aggregator.validateSignatures(ops, signature) {} catch {}\n"
    "        _validate(ops[0]);\n"
    "    }\n"
    "    function _validate(Op calldata op) internal {\n"
    "        IAccount(sender).validateUserOp{gas: g}(op, hash, funds);\n"
    "        IPaymaster(pm).validatePaymasterUserOp{gas: g}(op, hash, cost);\n"
    "    }\n"
    "}\n"
)


def _set_answers(sources: dict[str, str], contract: str) -> list[tuple[int, str, str]]:
    return [
        (int(item["line_number"]), str(item["matched_pattern"]), str(item["signer_support"]))
        for item in scan_deployed_source_set(sources, contract).findings
    ]


def _set_notes(sources: dict[str, str], contract: str) -> list[str]:
    return [
        str(item["signer_note"]) for item in scan_deployed_source_set(sources, contract).findings
    ]


def test_entry_point_reaches_all_three_calls() -> None:
    sources = {"EntryPoint.sol": ENTRY_POINT}
    assert _set_answers(sources, "EntryPoint") == [
        (6, AGGREGATOR, CALLEE_DECIDES),
        (10, ACCOUNT, CONTRACT_ONLY),
        (11, PAYMASTER, CONTRACT_ONLY),
    ]
    assert _set_notes(sources, "EntryPoint") == [AGGREGATOR_NOTE, ACCOUNT_NOTE, PAYMASTER_NOTE]


def test_answers_of_an_entry_point_give_an_undetermined_verdict() -> None:
    """The aggregator hand-off is unsettled, and that outranks the accepted contract signer."""
    answers = {
        answer for _line, _pattern, answer in _set_answers({"E.sol": ENTRY_POINT}, "EntryPoint")
    }
    assert SignerSupport.CALLEE_DECIDES in UNSETTLED
    assert SignerSupport.CONTRACT_ONLY in ACCEPTING
    assert answers == {CALLEE_DECIDES, CONTRACT_ONLY}


def test_calls_the_deployed_contract_does_not_reach_are_not_reached() -> None:
    sources = {
        "Helper.sol": (
            "library Helper {\n"
            "    function ask(address a) internal {\n"
            "        IAccount(a).validateUserOp(op, hash, funds);\n"
            "    }\n"
            "    function pay(address pm) internal {\n"
            "        IPaymaster(pm).validatePaymasterUserOp(op, hash, cost);\n"
            "    }\n"
            "    function all(address aggregator) internal {\n"
            "        IAggregator(aggregator).validateSignatures(ops, signature);\n"
            "    }\n"
            "}\n"
        ),
        "Token.sol": "contract Token {\n    function ping() external {}\n}\n",
    }
    assert _set_answers(sources, "Token") == [
        (3, ACCOUNT, NOT_REACHED),
        (6, PAYMASTER, NOT_REACHED),
        (9, AGGREGATOR, NOT_REACHED),
    ]
    account, paymaster, aggregator = _set_notes(sources, "Token")
    assert account.startswith(
        "Asks the account contract to approve its own user operation in library function ask. "
    )
    assert paymaster.startswith(
        "Asks the paymaster contract to approve paying for a user operation in library "
        "function pay. "
    )
    assert aggregator.startswith(
        "Passes the signatures of several user operations to an aggregator contract in "
        "library function all. "
    )
    for note in (account, paymaster, aggregator):
        assert "Token" in note and len(note) < MAX_SIGNER_NOTE_CHARS


def test_call_reached_through_a_library_of_the_set_is_contract_only() -> None:
    sources = {
        "Helper.sol": (
            "library Helper {\n"
            "    function ask(address a) internal {\n"
            "        IAccount(a).validateUserOp(op, hash, funds);\n"
            "    }\n"
            "}\n"
        ),
        "Entry.sol": (
            'import "./Helper.sol";\n'
            "contract Entry {\n"
            "    function handle(address a) external { Helper.ask(a); }\n"
            "}\n"
        ),
    }
    assert _set_answers(sources, "Entry") == [(3, ACCOUNT, CONTRACT_ONLY)]


def test_key_recovery_in_a_set_is_key_only_beside_an_account_call() -> None:
    sources = {
        "Entry.sol": (
            "contract Entry {\n"
            "    function handle(bytes32 h) external {\n"
            "        require(ecrecover(h, v, r, s) == bundler);\n"
            "        IAccount(sender).validateUserOp(op, h, funds);\n"
            "    }\n"
            "}\n"
        )
    }
    assert _set_answers(sources, "Entry") == [
        (3, "ecrecover", KEY_ONLY),
        (4, ACCOUNT, CONTRACT_ONLY),
    ]


# --- The words of a kind, for a label that has none of its own ----------------------------------


@pytest.mark.parametrize(
    ("kind", "support", "note_start", "unreached"),
    [
        (
            ASKED,
            CONTRACT_ONLY,
            "Asks the contract called to approve for itself",
            "Asks the contract called to approve for itself",
        ),
        (CALLEE, CALLEE_DECIDES, "Passes v, r and s", "Passes v, r and s to another contract"),
        (
            EITHER,
            KEY_OR_CONTRACT,
            "The called code accepts",
            "Calls a checker that accepts a key holder or a contract signer",
        ),
    ],
)
def test_every_kind_answered_directly_has_words_of_its_own(
    kind: str, support: str, note_start: str, unreached: str
) -> None:
    """A label without words of its own falls back on its kind's, reached or not."""
    answer = signer_support._direct_answer(kind, "a label with no words")
    assert answer.support == support
    assert answer.note.startswith(note_start)
    assert signer_support._unreached_start(kind, "a label with no words") == unreached


def test_only_the_three_erc4337_labels_have_words_of_their_own() -> None:
    assert set(signer_support._LABEL_WORDS) == {ACCOUNT, PAYMASTER, AGGREGATOR}
    for direct, unreached in signer_support._LABEL_WORDS.values():
        assert direct.startswith(unreached)
        assert direct.endswith(".") and not unreached.endswith(".")
