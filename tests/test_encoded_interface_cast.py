"""An encoded call whose interface is written around an address (issue #177).

The 0x v2 ``Exchange`` asks a wallet or a validator contract whether a signature
is valid by encoding ``IWallet(walletAddress).isValidSignature.selector`` and
sending it with ``staticcall`` in assembly. The interface is written around an
address there, and the scanner read an encoded function only when the interface
was plain names joined by dots. Both contract checks were missed, so the address
was reported as one whose every signature check needs a key.

``EXCHANGE`` below is a reduced copy of that contract. No test makes a network call.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from deployed.selection import SelectionEntry
from deployed.sourcify import Reply, contract_url
from deployed.survey import KeyOnlyScope, Status, Verdict, survey_address
from scanner.indirect_calls import (
    INDIRECT_RULES,
    FunctionReference,
    find_indirect_signature_calls,
    function_reference,
)
from scanner.limits import MAX_EXPRESSION_CHARS
from scanner.sink_scanner import scan_solidity_file
from scanner.source_set import scan_deployed_source_set

TIME_BUDGET_SECONDS = 5.0
HOSTILE_CHARS = 200_000

PERMIT_ARGS = "owner, spender, value, deadline, v, r, s"
DAI_ARGS = "holder, spender, nonce, expiry, allowed, v, r, s"
ERC721_ARGS = "spender, tokenId, deadline, v, r, s"

_THEN_SELECTOR = re.compile(r"\s*\.\s*selector\s*[,)]")
_THEN_COMMA = re.compile(r"\s*,")

# --- The contract that was misread ----------------------------------------------------------------

EXCHANGE = """pragma solidity 0.4.24;

contract IWallet {
    function isValidSignature(bytes32 hash, bytes signature) external view returns (bool isValid);
}

contract IValidator {
    function isValidSignature(bytes32 hash, address signerAddress, bytes signature)
        external
        view
        returns (bool isValid);
}

contract Exchange {
    enum SignatureType { Illegal, Invalid, EIP712, EthSign, Wallet, Validator, PreSigned }

    mapping (bytes32 => mapping (address => bool)) public preSigned;
    mapping (address => mapping (address => bool)) public allowedValidators;

    function fillOrder(bytes32 hash, address maker, bytes memory signature) public {
        require(isValidSignature(hash, maker, signature), "INVALID_ORDER_SIGNATURE");
    }

    function isValidSignature(bytes32 hash, address signerAddress, bytes memory signature)
        public
        view
        returns (bool isValid)
    {
        SignatureType signatureType = SignatureType(uint8(signature[signature.length - 1]));
        uint8 v;
        bytes32 r;
        bytes32 s;
        address recovered;
        if (signatureType == SignatureType.EIP712) {
            recovered = ecrecover(hash, v, r, s);
            isValid = signerAddress == recovered;
            return isValid;
        } else if (signatureType == SignatureType.EthSign) {
            recovered = ecrecover(keccak256(abi.encodePacked(hash)), v, r, s);
            isValid = signerAddress == recovered;
            return isValid;
        } else if (signatureType == SignatureType.Wallet) {
            isValid = isValidWalletSignature(hash, signerAddress, signature);
            return isValid;
        } else if (signatureType == SignatureType.Validator) {
            address validatorAddress = address(signature[0]);
            if (!allowedValidators[signerAddress][validatorAddress]) {
                return false;
            }
            isValid = isValidValidatorSignature(validatorAddress, hash, signerAddress, signature);
            return isValid;
        } else if (signatureType == SignatureType.PreSigned) {
            isValid = preSigned[hash][signerAddress];
            return isValid;
        }
        revert("SIGNATURE_UNSUPPORTED");
    }

    function isValidWalletSignature(bytes32 hash, address walletAddress, bytes signature)
        internal
        view
        returns (bool isValid)
    {
        bytes memory calldata = abi.encodeWithSelector(
            IWallet(walletAddress).isValidSignature.selector,
            hash,
            signature
        );
        assembly {
            if iszero(extcodesize(walletAddress)) {
                revert(0, 100)
            }
            let cdStart := add(calldata, 32)
            let success := staticcall(gas, walletAddress, cdStart, mload(calldata), cdStart, 32)
            switch success
            case 0 { revert(0, 100) }
            case 1 { isValid := mload(cdStart) }
        }
        return isValid;
    }

    function isValidValidatorSignature(
        address validatorAddress,
        bytes32 hash,
        address signerAddress,
        bytes signature
    )
        internal
        view
        returns (bool isValid)
    {
        bytes memory calldata = abi.encodeWithSelector(
            IValidator(signerAddress).isValidSignature.selector,
            hash,
            signerAddress,
            signature
        );
        assembly {
            if iszero(extcodesize(validatorAddress)) {
                revert(0, 100)
            }
            let cdStart := add(calldata, 32)
            let success := staticcall(gas, validatorAddress, cdStart, mload(calldata), cdStart, 32)
            switch success
            case 0 { revert(0, 100) }
            case 1 { isValid := mload(cdStart) }
        }
        return isValid;
    }
}
"""

# The same contract with each interface written the way the scanner already read.
EXCHANGE_PLAIN = EXCHANGE.replace("IWallet(walletAddress).", "IWallet.").replace(
    "IValidator(signerAddress).", "IValidator."
)


def _line_of(source: str, text: str) -> int:
    """The 1-based number of the only line of ``source`` that holds ``text``."""
    lines = [number for number, line in enumerate(source.split("\n"), start=1) if text in line]
    assert len(lines) == 1, (text, lines)
    return lines[0]


WALLET_LINE = _line_of(EXCHANGE, "IWallet(walletAddress).isValidSignature.selector")
VALIDATOR_LINE = _line_of(EXCHANGE, "IValidator(signerAddress).isValidSignature.selector")
EIP712_LINE = _line_of(EXCHANGE, "ecrecover(hash, v, r, s)")
ETH_SIGN_LINE = _line_of(EXCHANGE, "ecrecover(keccak256(")


def _scan(tmp_path: Path, source: str) -> list[tuple[int, str]]:
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8")
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


def _found(source: str) -> list[tuple[int, str]]:
    return find_indirect_signature_calls(source)


def test_both_contract_checks_of_the_exchange_are_reported(tmp_path: Path) -> None:
    assert _scan(tmp_path, EXCHANGE) == [
        (EIP712_LINE, "ecrecover"),
        (ETH_SIGN_LINE, "ecrecover"),
        (WALLET_LINE, "isValidSignature"),
        (VALIDATOR_LINE, "isValidSignature"),
    ]


def test_the_exchange_is_reported_as_it_is_with_plain_interfaces(tmp_path: Path) -> None:
    """Writing the interface around an address changes nothing that is reported."""
    assert _scan(tmp_path, EXCHANGE) == _scan(tmp_path, EXCHANGE_PLAIN)


def _answers(source: str) -> list[tuple[int, str, str]]:
    scan = scan_deployed_source_set({"Exchange.sol": source}, "Exchange")
    assert scan.contract_found is True
    assert scan.forwards_calls is False
    return [
        (int(item["line_number"]), str(item["matched_pattern"]), str(item["signer_support"]))
        for item in scan.findings
    ]


def test_no_check_of_the_exchange_is_answered_as_key_only() -> None:
    assert _answers(EXCHANGE) == [
        (EIP712_LINE, "ecrecover", "KEY_OR_CONTRACT"),
        (ETH_SIGN_LINE, "ecrecover", "KEY_OR_CONTRACT"),
        (WALLET_LINE, "isValidSignature", "KEY_OR_CONTRACT"),
        (VALIDATOR_LINE, "isValidSignature", "KEY_OR_CONTRACT"),
    ]
    assert _answers(EXCHANGE) == _answers(EXCHANGE_PLAIN)


def test_key_recovery_note_names_the_contract_check_it_also_reaches() -> None:
    scan = scan_deployed_source_set({"Exchange.sol": EXCHANGE}, "Exchange")
    notes = {int(item["line_number"]): str(item["signer_note"]) for item in scan.findings}
    assert f"(line {WALLET_LINE})" in notes[EIP712_LINE]
    assert "no ERC-1271 check" not in notes[EIP712_LINE]
    assert "no ERC-1271 check" not in notes[ETH_SIGN_LINE]


def test_exchange_without_its_contract_checks_is_still_key_only() -> None:
    """The answer follows from the two calls and not from anything else in the contract."""
    only_keys = EXCHANGE.replace("isValidSignature.selector", "isValid.selector")
    assert [answer for _line, _pattern, answer in _answers(only_keys)] == ["KEY_ONLY", "KEY_ONLY"]


TOP = "0x" + f"{1:040x}"
ENTRY = SelectionEntry(rank=1, address=TOP, transactions=10)


def _get(source: str) -> Reply:
    record = {
        "match": "exact_match",
        "chainId": "1",
        "address": TOP,
        "sources": {"Exchange.sol": {"content": source}},
        "compilation": {
            "language": "Solidity",
            "name": "Exchange",
            "fullyQualifiedName": "Exchange.sol:Exchange",
            "compilerSettings": {"remappings": []},
        },
        "proxyResolution": {"isProxy": False, "proxyType": None, "implementations": []},
    }
    return Reply(status=200, body=json.dumps(record).encode("utf-8"))


def _survey(source: str) -> tuple[Verdict, KeyOnlyScope | None]:
    def get(url: str) -> Reply:
        assert url == contract_url(1, TOP)
        return _get(source)

    record = survey_address(ENTRY, 1, get=get)
    assert record.status == Status.SCANNED
    assert record.code_not_scanned is False
    return record.verdict, record.key_only_scope


def test_the_address_is_no_longer_said_to_need_a_key_for_every_check() -> None:
    assert _survey(EXCHANGE) == (Verdict.CONTRACT_SIGNERS_ACCEPTED, None)
    assert _survey(EXCHANGE_PLAIN) == (Verdict.CONTRACT_SIGNERS_ACCEPTED, None)


def test_the_verdict_it_had_came_from_missing_the_two_calls() -> None:
    only_keys = EXCHANGE.replace("isValidSignature.selector", "isValid.selector")
    assert _survey(only_keys) == (Verdict.KEY_ONLY_PATH, KeyOnlyScope.EVERY_CHECK)


# --- Forms that are read --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "encoded",
    [
        "abi.encodeWithSelector(IWallet(wallet).isValidSignature.selector, hash, sig)",
        "abi.encodeWithSelector(IWallet(wallet).isValidSignature.selector)",
        "abi.encodeWithSelector(IValidator(signer).isValidSignature.selector, hash, signer, sig)",
        "abi . encodeWithSelector ( IWallet ( wallet ) . isValidSignature . selector , hash, sig)",
        "abi.encodeWithSelector(IWallet(address(uint160(wallet))).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet(payable(wallets[i])).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet(pick(a, b)).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(registry.wallet(i).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(lib.IWallet(wallet).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(a.b(c).d(e).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet().isValidSignature.selector, h, s)",
        "abi.encodeWithSelector($I(w).isValidSignature.selector, h, s)",
        "abi.encodeCall(IWallet(wallet).isValidSignature, (hash, sig))",
        "abi . encodeCall ( IWallet ( wallet ) . isValidSignature , (hash, sig))",
        "abi.encodeCall(IWallet(address(uint160(wallet))).isValidSignature, (hash, sig))",
        "abi.encodeCall(registry.wallet(i).isValidSignature, (hash, sig))",
    ],
)
def test_interface_written_around_an_address_is_read(encoded: str) -> None:
    assert _found(f"bytes memory data = {encoded};") == [(0, "isValidSignature")]


def test_reference_spread_over_lines_cites_the_line_of_the_function_name() -> None:
    source = (
        "bytes memory data = abi.encodeWithSelector(\n"
        "    IWallet(\n"
        "        walletAddress\n"
        "    )\n"
        "        .isValidSignature\n"
        "        .selector,\n"
        "    hash\n"
        ");\n"
    )
    assert _found(source) == [(4, "isValidSignature")]


@pytest.mark.parametrize(
    "encoded",
    [
        "abi.encodeWithSelector(IWallet(wallet).isValidSignature.selector, hash, sig)",
        "abi.encodeCall(IWallet(wallet).isValidSignature, (hash, sig))",
    ],
)
@pytest.mark.parametrize("keyword", ["staticcall", "call", "delegatecall"])
def test_encoded_call_that_a_low_level_call_sends_cites_the_keyword_line(
    encoded: str, keyword: str
) -> None:
    source = f"(bool ok, bytes memory out) = wallet\n    .{keyword}(\n        {encoded}\n    );\n"
    assert _found(source) == [(1, "isValidSignature")]


@pytest.mark.parametrize(
    ("encoded", "pattern"),
    [
        (f"abi.encodeWithSelector(IERC20Permit(token).permit.selector, {PERMIT_ARGS})", "permit"),
        (f"abi.encodeCall(IERC20Permit(token).permit, ({PERMIT_ARGS}))", "permit"),
        (f"abi.encodeWithSelector(IDai(dai).permit.selector, {DAI_ARGS})", "permit"),
        (f"abi.encodeCall(IDai(dai).permit, ({DAI_ARGS}))", "permit"),
        (f"abi.encodeWithSelector(INft(nft).permit.selector, {ERC721_ARGS})", "ERC721.permit"),
        (f"abi.encodeCall(INft(nft).permit, ({ERC721_ARGS}))", "ERC721.permit"),
        ("abi.encodeWithSelector(IPermit2(p).permit.selector, owner, single, sig)", "Permit2."),
        ("abi.encodeCall(IAllowanceTransfer(p).permit, (owner, single, sig))", "Permit2."),
        ("abi.encodeCall(ISignatureTransfer(p).permit, (owner, single, sig))", "Permit2."),
        ("abi.encodeWithSelector(IX(p).permitTransferFrom.selector, a, b, c, d)", "Permit2."),
        ("abi.encodeCall(IX(p).permitWitnessTransferFrom, (a, b, c, d, e, f))", "Permit2."),
        (
            "abi.encodeWithSelector(IAccount(sender).validateUserOp.selector, op, hash, funds)",
            "validateUserOp",
        ),
        ("abi.encodeCall(IAccount(sender).validateUserOp, (op, hash, funds))", "validateUserOp"),
        (
            "abi.encodeCall(IPaymaster(pm).validatePaymasterUserOp, (op, hash, cost))",
            "validatePaymasterUserOp",
        ),
        (
            "abi.encodeWithSelector(IAggregator(a).validateSignatures.selector, ops, sig)",
            "validateSignatures",
        ),
        ("abi.encodeCall(IAggregator(a).validateSignatures, (ops, sig))", "validateSignatures"),
    ],
)
def test_every_rule_is_read_through_an_interface_written_around_an_address(
    encoded: str, pattern: str
) -> None:
    assert _found(f"bytes memory data = {encoded};") == [(0, pattern)]


def test_the_cases_above_cover_every_rule() -> None:
    """A rule added later needs a case here before it is trusted through this form."""
    assert {rule.function for rule in INDIRECT_RULES} == {
        "isValidSignature",
        "permit",
        "permitTransferFrom",
        "permitWitnessTransferFrom",
        "validateUserOp",
        "validatePaymasterUserOp",
        "validateSignatures",
    }


def test_a_name_inside_the_brackets_counts_as_it_does_for_a_member_call() -> None:
    """``IGuard(permit2).permit(a, b, c)`` is reported, so its encoded form is as well."""
    member = "IGuard(permit2).permit(owner, single, sig);"
    encoded = "abi.encodeWithSelector(IGuard(permit2).permit.selector, owner, single, sig);"
    assert _found(member) == [(0, "Permit2.")]
    assert _found(encoded) == [(0, "Permit2.")]


# --- Forms that are not read ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "encoded",
    [
        # Wrong number of arguments for the rule.
        "abi.encodeWithSelector(IERC20Permit(token).permit.selector, owner, spender, value)",
        f"abi.encodeWithSelector(IERC20Permit(token).permit.selector, {PERMIT_ARGS}, extra, more)",
        "abi.encodeCall(IERC20Permit(token).permit, (owner, spender))",
        f"abi.encodeCall(IERC20Permit(token).permit, {PERMIT_ARGS})",
        "abi.encodeWithSelector(IAccount(sender).validateUserOp.selector, op, hash)",
        "abi.encodeCall(IAccount(sender).validateUserOp, (op, hash))",
        "abi.encodeCall(IPaymaster(pm).validatePaymasterUserOp, (op, hash))",
        "abi.encodeWithSelector(IX(p).permitTransferFrom.selector, a, b, c)",
        "abi.encodeCall(IX(p).permitWitnessTransferFrom, (a, b, c, d, e))",
        "abi.encodeWithSelector(IAggregator(a).validateSignatures.selector, ops)",
        # A name the rule asks for is missing.
        "abi.encodeWithSelector(IGuard(g).permit.selector, owner, single, sig)",
        "abi.encodeCall(IGuard(g).permit, (owner, single, sig))",
        "abi.encodeWithSelector(IAuth(a).validateSignatures.selector, hash, sigs)",
        "abi.encodeCall(IAuth(a).validateSignatures, (hash, sigs))",
        # Another function.
        "abi.encodeWithSelector(IWallet(w).isValidSignatureNow.selector, h, s)",
        "abi.encodeWithSelector(IWallet(w).isValid.selector, h, s)",
        "abi.encodeWithSelector(IERC20(token).transfer.selector, to, amount)",
        "abi.encodeCall(IWallet(w).isValidSignatureNow, (h, s))",
        # Not a reference to a function.
        "abi.encodeWithSelector(isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet(w)isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet(w).isValidSignature, h, s)",
        "abi.encodeWithSelector(IWallet(w).isValidSignature.selector.length, h, s)",
        "abi.encodeWithSelector(IWallet(w).isValidSignature.selectors, h, s)",
        "abi.encodeWithSelector(IWallet(w).isValidSignature selector, h, s)",
        "abi.encodeWithSelector(IWallet(w).selector.selector, h, s)",
        "abi.encodeWithSelector(IWallet(w)., h, s)",
        "abi.encodeWithSelector(.isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(, h, s)",
        "abi.encodeWithSelector()",
        "abi.encodeCall(isValidSignature, (h, s))",
        "abi.encodeCall(IWallet(w).isValidSignature.selector, (h, s))",
        "abi.encodeCall(IWallet(w).isValidSignature)",
        "abi.encodeCall(IWallet(w).isValidSignature, (h, s), extra)",
        # Brackets the path does not take.
        "abi.encodeWithSelector(wallets[i].isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet(w)[0].isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet{value: 1}(w).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet{value: 1}.isValidSignature.selector, h, s)",
        "abi.encodeWithSelector((IWallet(w)).isValidSignature.selector, h, s)",
        "abi.encodeWithSelector(IWallet(w)(x).isValidSignature.selector, h, s)",
        # The selector is not the first argument.
        "abi.encodeWithSelector(other, IWallet(w).isValidSignature.selector, h, s)",
        "abi.encodeCall(other, IWallet(w).isValidSignature, (h, s))",
        # Another encoder.
        "abi.encodePacked(IWallet(w).isValidSignature.selector, h, s)",
        "abi.encodePacked(IWallet(w).isValidSignature, (h, s))",
        "abi.encodeCallable(IWallet(w).isValidSignature, (h, s))",
        "myabi.encodeCall(IWallet(w).isValidSignature, (h, s))",
        "myabi.encodeWithSelector(IWallet(w).isValidSignature.selector, h, s)",
        "abi.encode(IWallet(w).isValidSignature.selector, h, s)",
    ],
)
def test_forms_that_are_not_an_encoded_signature_call(encoded: str) -> None:
    assert _found(f"bytes memory data = {encoded};") == []


@pytest.mark.parametrize(
    "source",
    [
        "abi.encodeWithSelector(IWallet(w.isValidSignature.selector, h, s);",
        "abi.encodeWithSelector(IWallet(w).isValidSignature.selector, h, s;",
        "abi.encodeWithSelector(IWallet(",
        "abi.encodeWithSelector(IWallet(w)",
        "abi.encodeWithSelector(IWallet(w).",
        "abi.encodeWithSelector(IWallet(w).isValidSignature",
        "abi.encodeWithSelector(IWallet(w).isValidSignature.selector",
        "abi.encodeWithSelector(",
        "abi.encodeWithSelector(   ",
        "abi.encodeCall(IWallet(w.isValidSignature, (h, s));",
        "abi.encodeCall(IWallet(w).isValidSignature, (h, s);",
        "abi.encodeCall(IWallet(",
        "abi.encodeCall(",
    ],
)
def test_text_that_ends_or_does_not_close_is_not_reported_and_does_not_raise(source: str) -> None:
    assert _found(source) == []


def test_reference_in_a_comment_or_a_string_is_not_reported(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    // abi.encodeWithSelector(IWallet(w).isValidSignature.selector, h, s);\n"
        "    /* abi.encodeCall(IWallet(w).isValidSignature, (h, s)); */\n"
        "    string constant NOTE =\n"
        '        "abi.encodeWithSelector(IWallet(w).isValidSignature.selector, h, s)";\n'
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_comment_inside_the_reference_does_not_hide_it(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    function f(address w, bytes32 h, bytes memory s) external {\n"
        "        bytes memory d = abi.encodeWithSelector(\n"
        "            IWallet(w /* the wallet */). // the ERC-1271 function\n"
        "                isValidSignature.selector,\n"
        "            h,\n"
        "            s\n"
        "        );\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == [(5, "isValidSignature")]


def test_selector_compared_and_not_encoded_is_not_reported(tmp_path: Path) -> None:
    source = (
        "contract A {\n"
        "    function f(address w, bytes4 x) external pure returns (bool) {\n"
        "        return x == IWallet(w).isValidSignature.selector;\n"
        "    }\n"
        "}\n"
    )
    assert _scan(tmp_path, source) == []


def test_member_call_inside_an_encoder_is_reported_as_the_member_call_it_is() -> None:
    source = "abi.encodeWithSelector(\n    IWallet(w).isValidSignature(h, s),\n    h\n);"
    assert _found(source) == [(1, "isValidSignature")]


# --- Forms read before are read as before ---------------------------------------------------------

READ_BEFORE = [
    ("abi.encodeWithSelector(IERC1271.isValidSignature.selector, hash, sig)", "isValidSignature"),
    ("abi.encodeWithSelector(IERC1271.isValidSignature.selector)", "isValidSignature"),
    ("abi.encodeWithSelector(a.b.IERC1271.isValidSignature.selector, h, s)", "isValidSignature"),
    ("abi.encodeWithSelector(this.isValidSignature.selector, h, s)", "isValidSignature"),
    ("abi.encodeCall(IERC1271.isValidSignature, (hash, sig))", "isValidSignature"),
    ("abi . encodeCall ( IERC1271 . isValidSignature , (hash, sig))", "isValidSignature"),
    ("abi.encodeCall(interfaces.IERC1271.isValidSignature, (hash, sig))", "isValidSignature"),
    (f"abi.encodeWithSelector(IERC20Permit.permit.selector, {PERMIT_ARGS})", "permit"),
    (f"abi.encodeCall(IERC20Permit.permit, ({PERMIT_ARGS}))", "permit"),
    (f"abi.encodeCall(INft.permit, ({ERC721_ARGS}))", "ERC721.permit"),
    ("abi.encodeCall(IPermit2.permit, (owner, permitSingle, sig))", "Permit2."),
    ("abi.encodeCall(config.permit2.permit, (owner, permitSingle, sig))", "Permit2."),
    ("abi.encodeWithSelector(IAccount.validateUserOp.selector, op, hash, 0)", "validateUserOp"),
    ("abi.encodeCall(IAggregator.validateSignatures, (ops, signature))", "validateSignatures"),
]


@pytest.mark.parametrize(("encoded", "pattern"), READ_BEFORE)
def test_plain_interface_is_read_as_before(encoded: str, pattern: str) -> None:
    assert _found(f"bytes memory data = {encoded};") == [(0, pattern)]


def test_two_permit_rules_on_one_encoder_are_each_decided_by_the_argument_count() -> None:
    source = (
        f"a = abi.encodeCall(IToken(t).permit, ({PERMIT_ARGS}));\n"
        f"b = abi.encodeCall(IToken(t).permit, ({ERC721_ARGS}));\n"
        "c = abi.encodeCall(IPermit2(t).permit, (owner, single, sig));\n"
        "d = abi.encodeCall(IToken(t).permit, (owner, single, sig));\n"
    )
    assert _found(source) == [(0, "permit"), (1, "ERC721.permit"), (2, "Permit2.")]


def test_same_reference_twice_on_one_line_is_reported_once() -> None:
    encoded = "abi.encodeWithSelector(IWallet(w).isValidSignature.selector, h, s)"
    assert _found(f"a = {encoded}; b = {encoded};") == [(0, "isValidSignature")]


def test_answer_is_the_same_each_time() -> None:
    assert _found(EXCHANGE) == _found(EXCHANGE)


# --- The reference reader -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "path", "function"),
    [
        ("IWallet.isValidSignature.selector,", "IWallet.", "isValidSignature"),
        ("IWallet(w).isValidSignature.selector,", "IWallet(w).", "isValidSignature"),
        ("IWallet(w).isValidSignature.selector)", "IWallet(w).", "isValidSignature"),
        ("a.b(c).d.permit.selector,", "a.b(c).d.", "permit"),
        ("I ( w ) . f . selector ,", "I ( w ) . ", "f"),
        ("I(w)\n.f\n.selector,", "I(w)\n.", "f"),
        ("selector.selector.selector,", "selector.", "selector"),
    ],
)
def test_reference_gives_the_path_the_function_and_where_its_name_is(
    text: str, path: str, function: str
) -> None:
    for lead in ("", "  ", "\n\t"):
        reference = function_reference(lead + text, 0, _THEN_SELECTOR)
        assert reference == FunctionReference(path, function, len(lead) + len(path))
        assert (lead + text)[reference.name :].startswith(function)


def test_reference_is_read_from_where_it_is_asked() -> None:
    text = "junk(IWallet(w).isValidSignature.selector, h)"
    assert function_reference(text, 0, _THEN_SELECTOR) is None
    assert function_reference(text, 5, _THEN_SELECTOR) == FunctionReference(
        "IWallet(w).", "isValidSignature", 16
    )
    assert function_reference(text, len(text), _THEN_SELECTOR) is None
    assert function_reference("", 0, _THEN_SELECTOR) is None


def test_what_must_follow_the_name_decides_which_name_is_the_function() -> None:
    assert function_reference("I(w).f, (a)", 0, _THEN_COMMA) == FunctionReference("I(w).", "f", 5)
    assert function_reference("I(w).f, (a)", 0, _THEN_SELECTOR) is None
    # Read for ``encodeCall``, the function of this text is ``selector``, which no rule names.
    assert function_reference("I(w).f.selector, a", 0, _THEN_COMMA) == FunctionReference(
        "I(w).f.", "selector", 7
    )
    assert _found("abi.encodeCall(IWallet(w).isValidSignature.selector, (h, s));") == []


@pytest.mark.parametrize(
    "text",
    [
        "f.selector,",
        "(I(w)).f.selector,",
        "I(w.f.selector,",
        "I(w)f.selector,",
        "I(w)..f.selector,",
        "I[w].f.selector,",
        "I(w).(f).selector,",
        "I(w).f.selector",
        "I(w).f.selector;",
        "I(w).",
        "I(w)",
        "I(",
        "I",
        ".",
        "   ",
    ],
)
def test_text_that_is_not_a_reference(text: str) -> None:
    assert function_reference(text, 0, _THEN_SELECTOR) is None


def test_reference_is_immutable() -> None:
    reference = FunctionReference("I.", "f", 2)
    with pytest.raises(AttributeError):
        reference.name = 3  # type: ignore[misc]


def _path(length: int) -> str:
    """A path of ``length`` characters: an interface around a long name, and its dot."""
    return "I(" + "w" * (length - 4) + ")."


@pytest.mark.parametrize(
    ("extra", "resolved"), [(-1, True), (0, True), (1, False), (2, False), (1_000, False)]
)
def test_path_length_limit(extra: int, resolved: bool) -> None:
    path = _path(MAX_EXPRESSION_CHARS + extra)
    assert len(path) == MAX_EXPRESSION_CHARS + extra
    selector = f"abi.encodeWithSelector({path}isValidSignature.selector, h, s);"
    call = f"abi.encodeCall({path}isValidSignature, (h, s));"
    assert bool(_found(selector)) is resolved
    assert bool(_found(call)) is resolved
    reference = function_reference(f"{path}f.selector,", 0, _THEN_SELECTOR)
    assert (reference is not None) is resolved


def test_path_length_does_not_count_the_space_before_it() -> None:
    path = _path(MAX_EXPRESSION_CHARS)
    source = f"abi.encodeWithSelector({' ' * 500}{path}isValidSignature.selector, h, s);"
    assert _found(source) == [(0, "isValidSignature")]


def test_path_of_many_short_names_is_limited_like_one_long_name() -> None:
    inside = "a." * (MAX_EXPRESSION_CHARS // 2)
    past = "a." * (MAX_EXPRESSION_CHARS // 2 + 1)
    assert len(inside) == MAX_EXPRESSION_CHARS
    assert _found(f"abi.encodeWithSelector({inside}isValidSignature.selector, h, s);")
    assert not _found(f"abi.encodeWithSelector({past}isValidSignature.selector, h, s);")


# --- Text written to be slow ----------------------------------------------------------------------

_CAST_LINE = "d = abi.encodeWithSelector(IWallet(w).isValidSignature.selector, h, s);\n"
_CALL_LINE = "d = abi.encodeCall(IWallet(w).isValidSignature, (h, s));\n"

HOSTILE_SHAPES = {
    "many-encoded-casts": (_CAST_LINE * (HOSTILE_CHARS // len(_CAST_LINE)), None),
    "many-encode-call-casts": (_CALL_LINE * (HOSTILE_CHARS // len(_CALL_LINE)), None),
    "unclosed-casts-in-encoders": ("abi.encodeWithSelector(I(" * (HOSTILE_CHARS // 25), 0),
    "unclosed-casts-in-encode-calls": ("abi.encodeCall(I(" * (HOSTILE_CHARS // 17), 0),
    "encoders-chained-as-one-path": ("abi.encodeWithSelector(x)." * (HOSTILE_CHARS // 26), 0),
    "encode-calls-chained-as-one-path": ("abi.encodeCall(x)." * (HOSTILE_CHARS // 18), 0),
    "nested-casts-in-one-encoder": (
        "abi.encodeWithSelector("
        + "I(" * (HOSTILE_CHARS // 3)
        + ")" * (HOSTILE_CHARS // 3)
        + ".isValidSignature.selector, h, s);",
        # What the brackets hold is part of the path, and this path is past the limit.
        0,
    ),
    "one-long-path-in-an-encoder": (
        "abi.encodeWithSelector(" + "a." * (HOSTILE_CHARS // 2) + "isValidSignature.selector, h);",
        0,
    ),
    "one-long-chain-of-casts-in-an-encoder": (
        "abi.encodeWithSelector(" + "a(b)." * (HOSTILE_CHARS // 5) + "permit.selector, h);",
        0,
    ),
    "encoders-each-with-a-path-at-the-limit": (
        ("abi.encodeWithSelector(" + "a." * (MAX_EXPRESSION_CHARS // 2) + "x.selector, h);\n")
        * (HOSTILE_CHARS // 290),
        0,
    ),
    "spaces-after-each-encoder": (
        ("abi.encodeWithSelector(" + " " * 77) * (HOSTILE_CHARS // 100),
        0,
    ),
}


@pytest.mark.parametrize("shape", sorted(HOSTILE_SHAPES))
def test_hostile_shape_is_scanned_within_the_time_budget(shape: str, tmp_path: Path) -> None:
    source, expected = HOSTILE_SHAPES[shape]
    assert len(source) >= HOSTILE_CHARS * 0.9
    path = tmp_path / "Case.sol"
    path.write_text(source, encoding="utf-8", newline="")

    started = time.perf_counter()
    findings = scan_solidity_file(str(path))
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_BUDGET_SECONDS, f"{shape}: {elapsed:.2f}s for {len(source)} characters"
    if expected is None:
        expected = source.count("\n")
    assert len(findings) == expected
