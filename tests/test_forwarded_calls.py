"""A contract that hands unknown calls to code that was not scanned (issue #173).

Four contracts were reported as checking no signature because only their own
source was read: each forwards the calls it does not recognise with
``delegatecall``, and Sourcify names no implementation for any of them. The
shapes below are reduced copies of those four. No test makes a network call.
"""

from __future__ import annotations

import json
import time
from typing import Any

import pytest
from pydantic import ValidationError

from deployed import audit as audit_module
from deployed.audit import (
    FORWARDS_NOTE,
    DeployedScan,
    ScannedContract,
    build_address_report,
    forwards_to_unscanned_code,
    scan_deployed_contract,
    scan_verified_contract,
)
from deployed.selection import SelectionEntry
from deployed.sourcify import Reply, VerifiedContract, contract_url
from deployed.survey import (
    KeyOnlyScope,
    Status,
    Survey,
    SurveyedContract,
    SurveyRecord,
    UnscannedImplementation,
    Verdict,
    code_not_scanned,
    key_only_scope,
    record_of,
    summarise,
    survey_address,
    verdict_of,
)
from scanner import signer_support
from scanner.lexer import prepare_source_for_scan
from scanner.signer_support import forwards_unknown_calls
from scanner.source_set import DeployedSetScan, scan_deployed_source_set

TIME_BUDGET_SECONDS = 5.0


def _address(number: int) -> str:
    return "0x" + f"{number:040x}"


TOP, LOGIC, SECOND, GONE = (_address(number) for number in range(1, 5))

# --- Reduced copies of the four contracts ---------------------------------------------------------

# Safe's proxy: the unnamed fallback of Solidity 0.5, forwarding in assembly.
SAFE_PROXY = (
    "pragma solidity ^0.5.0;\n"
    "contract Proxy {\n"
    "    address internal masterCopy;\n"
    "    constructor(address _masterCopy) public { masterCopy = _masterCopy; }\n"
    "    function ()\n"
    "        external\n"
    "        payable\n"
    "    {\n"
    "        assembly {\n"
    "            let masterCopy := and(sload(0), 0xffffffffffffffffffffffffffffffffffffffff)\n"
    "            calldatacopy(0, 0, calldatasize())\n"
    "            let success := delegatecall(gas, masterCopy, 0, calldatasize(), 0, 0)\n"
    "            returndatacopy(0, 0, returndatasize())\n"
    "            if eq(success, 0) { revert(0, returndatasize()) }\n"
    "            return(0, returndatasize())\n"
    "        }\n"
    "    }\n"
    "}\n"
)
# The xDAI bridge's proxy: the fallback is inherited, three contracts up.
BRIDGE_PROXY = (
    "pragma solidity 0.4.24;\n"
    "contract EternalStorage { mapping(bytes32 => uint256) internal uintStorage; }\n"
    "contract Proxy {\n"
    "    function implementation() public view returns (address);\n"
    "    function () payable public {\n"
    "        address _impl = implementation();\n"
    "        require(_impl != address(0));\n"
    "        assembly {\n"
    "            let ptr := mload(0x40)\n"
    "            calldatacopy(ptr, 0, calldatasize)\n"
    "            let result := delegatecall(gas, _impl, ptr, calldatasize, 0, 0)\n"
    "            returndatacopy(ptr, 0, returndatasize)\n"
    "            switch result\n"
    "            case 0 { revert(ptr, returndatasize) }\n"
    "            default { return(ptr, returndatasize) }\n"
    "        }\n"
    "    }\n"
    "}\n"
    "contract UpgradeabilityStorage {\n"
    "    address internal _implementation;\n"
    "    function implementation() public view returns (address) { return _implementation; }\n"
    "}\n"
    "contract UpgradeabilityProxy is Proxy, UpgradeabilityStorage {}\n"
    "contract OwnedUpgradeabilityProxy is UpgradeabilityProxy {\n"
    "    function upgradeTo(address implementation) public { _implementation = implementation; }\n"
    "}\n"
    "contract EternalStorageProxy is OwnedUpgradeabilityProxy, EternalStorage {}\n"
)
# The 0x v4 proxy: a Solidity call, to the contract registered for the selector.
ZERO_EX = (
    "pragma solidity ^0.6.5;\n"
    'import "./LibProxyStorage.sol";\n'
    "contract ZeroEx {\n"
    "    fallback() external payable {\n"
    "        bytes4 selector = msg.data.readBytes4(0);\n"
    "        address impl = getFunctionImplementation(selector);\n"
    "        if (impl == address(0)) { _revertWithData(abi.encode(selector)); }\n"
    "        (bool success, bytes memory resultData) = impl.delegatecall(msg.data);\n"
    "        if (!success) { _revertWithData(resultData); }\n"
    "        _returnWithData(resultData);\n"
    "    }\n"
    "    receive() external payable {}\n"
    "    function getFunctionImplementation(bytes4 selector) public view returns (address impl) {\n"
    "        return LibProxyStorage.getStorage().impls[selector];\n"
    "    }\n"
    "    function _revertWithData(bytes memory data) private pure {\n"
    "        assembly { revert(add(data, 32), mload(data)) }\n"
    "    }\n"
    "    function _returnWithData(bytes memory data) private pure {\n"
    "        assembly { return(add(data, 32), mload(data)) }\n"
    "    }\n"
    "}\n"
)
ZERO_EX_STORAGE = (
    "library LibProxyStorage {\n"
    "    struct Storage { mapping(bytes4 => address) impls; }\n"
    "    function getStorage() internal pure returns (Storage storage stor) {\n"
    "        assembly { stor_slot := 1 }\n"
    "    }\n"
    "}\n"
)
# Velora's adapter: a module is looked up by selector and run in assembly.
ADAPTER = (
    "pragma solidity 0.8.25;\n"
    "contract Adapter {\n"
    "    mapping(bytes4 => address) internal selectorToModule;\n"
    "    fallback() external payable {\n"
    "        address module = selectorToModule[msg.sig];\n"
    "        assembly {\n"
    "            if iszero(module) { revert(0x1c, 0x04) }\n"
    "            let x := mload(0x40)\n"
    "            calldatacopy(x, 0x00, calldatasize())\n"
    "            let result := delegatecall(gas(), module, x, calldatasize(), 0x00, 0x00)\n"
    "            let size := returndatasize()\n"
    "            returndatacopy(x, 0x00, size)\n"
    "            if iszero(result) { revert(x, size) }\n"
    "            return(x, size)\n"
    "        }\n"
    "    }\n"
    "    receive() external payable {}\n"
    "}\n"
)

SEEN: list[tuple[str, dict[str, str], str]] = [
    ("Proxy", {"Proxy.sol": SAFE_PROXY}, "Proxy.sol"),
    ("EternalStorageProxy", {"EternalStorageProxy.sol": BRIDGE_PROXY}, "EternalStorageProxy.sol"),
    ("ZeroEx", {"src/ZeroEx.sol": ZERO_EX, "src/LibProxyStorage.sol": ZERO_EX_STORAGE}, "src/"),
    ("Adapter", {"src/adapter/Adapter.sol": ADAPTER}, "src/adapter/Adapter.sol"),
]

LOGIC_SOURCE = (
    "contract Logic {\n"
    "    function check(bytes32 h, address a) external pure {\n"
    "        require(ecrecover(h, 27, bytes32(0), bytes32(0)) == a);\n"
    "    }\n"
    "}\n"
)
PLAIN_LOGIC = "contract Logic {\n    function f() external {}\n}\n"


def _forwards(sources: dict[str, str], contract: str) -> bool:
    prepared = {name: prepare_source_for_scan(text) for name, text in sources.items()}
    return forwards_unknown_calls(prepared, contract)


def _one(body: str, *, name: str = "C", before: str = "", after: str = "") -> bool:
    return _forwards({"C.sol": f"{before}contract {name} {{\n{body}\n}}\n{after}"}, name)


DELEGATE = "address(impl).delegatecall(msg.data);"
ASSEMBLY = "assembly { let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0) }"

# --- The scanner: which contracts forward ---------------------------------------------------------


@pytest.mark.parametrize(("contract", "sources", "_declaring"), SEEN)
def test_each_shape_that_was_missed_is_seen_to_forward(
    contract: str, sources: dict[str, str], _declaring: str
) -> None:
    assert _forwards(sources, contract) is True


@pytest.mark.parametrize(
    "head",
    [
        "fallback() external payable",
        "fallback() external",
        "fallback(bytes calldata input) external payable returns (bytes memory)",
        "fallback() external payable virtual",
        "function () external payable",
        "function() external payable",
        "function () payable public",
        "function() public",
        "function ()",
    ],
)
@pytest.mark.parametrize("body", [DELEGATE, ASSEMBLY])
def test_both_forms_of_fallback_count(head: str, body: str) -> None:
    assert _one(f"    {head} {{ {body} }}") is True


@pytest.mark.parametrize(
    "body",
    [
        "    function run(address impl) external { address(impl).delegatecall(msg.data); }",
        "    function run(address impl) public { IMPL.delegatecall(msg.data); }\n"
        "    fallback() external payable {}",
        "    constructor(address impl) { address(impl).delegatecall(msg.data); }\n"
        "    fallback() external payable {}",
        "    receive() external payable { address(this).delegatecall(msg.data); }",
        "    modifier viaImpl() { address(this).delegatecall(msg.data); _; }\n"
        "    function f() external viaImpl {}\n"
        "    fallback() external payable {}",
        "    function helper() internal { address(this).delegatecall(msg.data); }\n"
        "    function f() external { helper(); }\n"
        "    fallback() external payable {}",
    ],
)
def test_delegatecall_that_no_fallback_reaches_is_not_forwarding(body: str) -> None:
    assert _one(body) is False


@pytest.mark.parametrize(
    "body",
    [
        "",
        "{}",
        "impl.call(msg.data);",
        "impl.staticcall(msg.data);",
        "assembly { let ok := call(gas(), impl, 0, 0, calldatasize(), 0, 0) }",
        "assembly { let ok := staticcall(gas(), impl, 0, calldatasize(), 0, 0) }",
        "assembly { let ok := callcode(gas(), impl, 0, 0, calldatasize(), 0, 0) }",
        "revert();",
        "delegatecalls += 1;",
        "mydelegatecall(impl);",
        "delegatecall_count++;",
        "$delegatecall(impl);",
        "// impl.delegatecall(msg.data);",
        "/* delegatecall(gas(), impl, 0, 0, 0, 0) */",
        'emit Note("delegatecall(msg.data)");',
        "emit Note('impl.delegatecall(msg.data)');",
    ],
)
def test_fallback_without_a_delegatecall_does_not_forward(body: str) -> None:
    assert _one(f"    fallback() external payable {{ {body} }}") is False
    assert _one(f"    function () external payable {{ {body} }}") is False


def test_contract_without_a_fallback_does_not_forward() -> None:
    assert _one("    function f() external {}") is False
    assert _one("") is False


def test_delegatecall_is_followed_through_calls() -> None:
    body = (
        "    fallback() external payable virtual { _fallback(); }\n"
        "    function _fallback() internal virtual { _delegate(_implementation()); }\n"
        "    function _implementation() internal view virtual returns (address) { return impl; }\n"
        f"    function _delegate(address impl) internal virtual {{ {ASSEMBLY} }}"
    )
    assert _one(body) is True
    assert _one(body.replace("{ _fallback(); }", "{ }")) is False
    assert _one(body.replace("{ _delegate(_implementation()); }", "{ }")) is False


def test_delegatecall_is_followed_through_a_modifier_of_the_fallback() -> None:
    body = (
        f"    modifier forwarded() {{ {DELEGATE} _; }}\n"
        "    modifier plain() { _; }\n"
        "    fallback() external payable MODIFIER {}"
    )
    assert _one(body.replace("MODIFIER", "forwarded")) is True
    assert _one(body.replace("MODIFIER", "plain")) is False


def test_delegatecall_is_followed_into_a_library_in_another_source() -> None:
    sources = {
        "Top.sol": (
            'import "./Forward.sol";\n'
            "contract Top {\n"
            "    fallback() external payable { Forward.run(impl); }\n"
            "}\n"
        ),
        "Forward.sol": (
            f"library Forward {{\n    function run(address impl) internal {{ {DELEGATE} }}\n}}\n"
        ),
    }
    assert _forwards(sources, "Top") is True
    sources["Forward.sol"] = sources["Forward.sol"].replace(DELEGATE, "impl.call(msg.data);")
    assert _forwards(sources, "Top") is False


def test_fallback_of_a_contract_it_inherits_counts_across_sources() -> None:
    sources = {
        "Top.sol": 'import "./Base.sol";\ncontract Top is Middle {}\n',
        "Base.sol": (
            f"contract Base {{\n    fallback() external payable {{ {DELEGATE} }}\n}}\n"
            "contract Middle is Base {}\n"
        ),
    }
    assert _forwards(sources, "Top") is True
    assert _forwards(sources, "Middle") is True
    assert _forwards(sources, "Base") is True


def test_fallback_that_a_nearer_contract_overrides_is_not_looked_at() -> None:
    base = f"contract Base {{\n    fallback() external payable virtual {{ {DELEGATE} }}\n}}\n"
    quiet = "contract Top is Base {\n    fallback() external payable override {}\n}\n"
    assert _forwards({"T.sol": base + quiet}, "Top") is False
    assert _forwards({"T.sol": base + quiet}, "Base") is True
    plain = "contract Base {\n    fallback() external payable virtual {}\n}\n"
    loud = (
        f"contract Top is Base {{\n    fallback() external payable override {{ {DELEGATE} }}\n}}\n"
    )
    assert _forwards({"T.sol": plain + loud}, "Top") is True
    assert _forwards({"T.sol": plain + loud}, "Base") is False


def test_only_the_named_contract_and_what_it_inherits_are_asked() -> None:
    other = f"contract Other {{\n    fallback() external payable {{ {DELEGATE} }}\n}}\n"
    top = "contract Top {\n    fallback() external payable {}\n    function f() external {}\n}\n"
    assert _forwards({"A.sol": other, "B.sol": top}, "Top") is False
    assert _forwards({"A.sol": other, "B.sol": top}, "Other") is True


@pytest.mark.parametrize("name", ["Missing", "", "top", "Top Other", "fallback", "contract"])
def test_contract_that_no_source_declares_does_not_forward(name: str) -> None:
    source = f"contract Top {{\n    fallback() external payable {{ {DELEGATE} }}\n}}\n"
    assert _forwards({"T.sol": source}, name) is False


def test_fallback_in_an_interface_or_without_a_body_is_not_one() -> None:
    assert _one("    function () external callback;\n    function f() external {}") is False
    interface = "interface IProxy {\n    fallback() external payable;\n}\n"
    assert _one(f"    function f() external {{ {DELEGATE} }}", before=interface) is False
    assert _forwards({"I.sol": interface}, "IProxy") is False


def test_set_without_the_word_is_answered_without_reading_its_functions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_args: Any) -> None:
        raise AssertionError("the functions were read")

    monkeypatch.setattr(signer_support, "_units", refuse)
    assert _one("    fallback() external payable { impl.call(msg.data); }") is False
    assert forwards_unknown_calls({}, "C") is False
    with pytest.raises(AssertionError, match="functions were read"):
        _one(f"    fallback() external payable {{ {DELEGATE} }}")


def test_answer_is_the_same_each_time_and_changes_nothing() -> None:
    prepared = {name: prepare_source_for_scan(text) for name, text in SEEN[2][1].items()}
    before = dict(prepared)
    assert [forwards_unknown_calls(prepared, "ZeroEx") for _ in range(3)] == [True] * 3
    assert prepared == before


def test_long_chain_of_calls_is_followed_in_bounded_time() -> None:
    count = 3000
    steps = "".join(
        f"    function step{index}() internal {{ step{index + 1}(); }}\n" for index in range(count)
    )
    body = (
        f"    fallback() external payable {{ step0(); }}\n{steps}"
        f"    function step{count}() internal {{ {DELEGATE} }}"
    )
    started = time.perf_counter()
    assert _one(body) is True
    assert _one(body.replace(DELEGATE, "impl.call(msg.data);")) is False
    assert time.perf_counter() - started < TIME_BUDGET_SECONDS


def test_calls_that_go_round_end() -> None:
    body = (
        "    fallback() external payable { a(); }\n"
        "    function a() internal { b(); }\n"
        "    function b() internal { a(); }\n"
        f"    function unused() internal {{ {DELEGATE} }}"
    )
    assert _one(body) is False


# --- The scan of a set of sources -----------------------------------------------------------------


@pytest.mark.parametrize(("contract", "sources", "_declaring"), SEEN)
def test_scan_of_a_set_says_the_contract_forwards(
    contract: str, sources: dict[str, str], _declaring: str
) -> None:
    scan = scan_deployed_source_set(sources, contract)
    assert scan.forwards_calls is True
    assert scan.contract_found is True
    assert scan.findings == []


def test_scan_of_a_set_says_when_it_does_not() -> None:
    assert scan_deployed_source_set({"L.sol": LOGIC_SOURCE}, "Logic").forwards_calls is False
    assert scan_deployed_source_set({"L.sol": PLAIN_LOGIC}, "Logic").forwards_calls is False
    assert DeployedSetScan(findings=[], contract_found=True).forwards_calls is False


def test_scan_of_a_set_whose_contract_is_not_declared_does_not_forward() -> None:
    sources = {"P.sol": SAFE_PROXY + LOGIC_SOURCE}
    lost = scan_deployed_source_set(sources, "Missing")
    assert (lost.contract_found, lost.forwards_calls) == (False, False)
    found = scan_deployed_source_set(sources, "Proxy")
    assert (found.contract_found, found.forwards_calls) == (True, True)


def test_forwarding_changes_no_finding() -> None:
    quiet = SAFE_PROXY.replace("delegatecall(gas, masterCopy, 0,", "call(gas, masterCopy, 0, 0,")
    with_logic = scan_deployed_source_set({"P.sol": SAFE_PROXY + LOGIC_SOURCE}, "Proxy")
    without = scan_deployed_source_set({"P.sol": quiet + LOGIC_SOURCE}, "Proxy")
    assert (with_logic.forwards_calls, without.forwards_calls) == (True, False)
    # The quoted lines around the sink hold the changed word, and nothing else differs.
    (found,), (other,) = with_logic.findings, without.findings
    assert set(found) == set(other)
    assert [key for key in found if found[key] != other[key]] == ["context_window"]
    assert (found["line_number"], found["signer_support"]) == (21, "NOT_REACHED")


# --- The scan of an address -----------------------------------------------------------------------


def _verified(
    address: str,
    name: str,
    sources: dict[str, str],
    declaring: str | None = None,
    implementations: list[str] | None = None,
) -> VerifiedContract:
    source_name = declaring if declaring in sources else next(iter(sources))
    return VerifiedContract(
        chain_id=1,
        address=address,
        name=name,
        source_name=source_name,
        match="exact_match",
        sources=sources,
        implementations=implementations or [],
    )


def _reply(
    address: str,
    name: str,
    sources: dict[str, str],
    *,
    implementations: list[str] | None = None,
) -> Reply:
    record = {
        "match": "exact_match",
        "chainId": "1",
        "address": address,
        "sources": {key: {"content": text} for key, text in sources.items()},
        "compilation": {
            "language": "Solidity",
            "name": name,
            "fullyQualifiedName": f"{next(iter(sources))}:{name}",
            "compilerSettings": {"remappings": []},
        },
        # What Sourcify answered for each of the four: not a proxy.
        "proxyResolution": {
            "isProxy": bool(implementations),
            "proxyType": None,
            "implementations": [{"address": item} for item in implementations or []],
        },
    }
    return Reply(status=200, body=json.dumps(record).encode("utf-8"))


class Server:
    """Answers requests from a table. An address that is not in it is not verified."""

    def __init__(self, replies: dict[str, Reply]) -> None:
        self.replies = {contract_url(1, address): reply for address, reply in replies.items()}
        self.asked: list[str] = []

    def __call__(self, url: str) -> Reply:
        self.asked.append(url)
        return self.replies.get(url, Reply(status=404, body=b'{"match": null}'))


@pytest.mark.parametrize(("contract", "sources", "declaring"), SEEN)
def test_scanned_contract_carries_the_answer(
    contract: str, sources: dict[str, str], declaring: str
) -> None:
    item = scan_verified_contract(_verified(TOP, contract, sources, declaring))
    assert item.forwards_calls is True
    assert item.entry_points_found is True
    assert item.sinks == ()


def test_scanned_contract_that_does_not_forward_says_so() -> None:
    item = scan_verified_contract(_verified(TOP, "Logic", {"L.sol": LOGIC_SOURCE}))
    assert item.forwards_calls is False
    assert ScannedContract(item.contract, "contract", (), 1, 0).forwards_calls is False


def test_source_the_contract_does_not_use_is_not_asked() -> None:
    """Only the sources reached from the declaring one are scanned, here as for the sinks."""
    sources = {"L.sol": PLAIN_LOGIC, "Unused.sol": SAFE_PROXY}
    assert scan_verified_contract(_verified(TOP, "Logic", sources)).forwards_calls is False


@pytest.mark.parametrize(
    ("scanned", "unscanned", "expected"),
    [
        ([], 0, False),
        ([("contract", False)], 0, False),
        ([("contract", True)], 0, True),
        ([("contract", True)], 1, False),
        ([("contract", False)], 1, False),
        ([("contract", True), ("implementation", False)], 0, False),
        ([("contract", True), ("implementation", False)], 1, False),
        ([("contract", False), ("implementation", False)], 0, False),
        ([("contract", True), ("implementation", True)], 0, True),
        ([("contract", False), ("implementation", True)], 0, True),
        ([("contract", False), ("implementation", True)], 1, True),
        ([("contract", True), ("implementation", False), ("implementation", True)], 0, True),
        ([("contract", True), ("implementation", False), ("implementation", False)], 0, False),
    ],
)
def test_when_forwarded_code_was_not_scanned(
    scanned: list[tuple[str, bool]], unscanned: int, expected: bool
) -> None:
    assert forwards_to_unscanned_code(scanned, unscanned) is expected


def test_address_that_forwards_with_no_implementation_named_says_so_in_its_report() -> None:
    server = Server({TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY})})
    scan = scan_deployed_contract(TOP, get=server)
    assert [item.forwards_calls for item in scan.scanned] == [True]
    assert scan.unavailable == ()
    assert scan.forwards_to_unscanned_code is True
    report = build_address_report(scan)
    assert report.findings == []
    assert report.summary.endswith(FORWARDS_NOTE)
    assert "that code was not scanned" in FORWARDS_NOTE
    assert "a signature check may run that is not among them" in FORWARDS_NOTE
    assert "Sourcify" not in FORWARDS_NOTE  # also said when implementations are not followed
    assert len(server.asked) == 1


def test_address_whose_implementation_was_scanned_gets_no_such_note() -> None:
    server = Server(
        {
            TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[LOGIC]),
            LOGIC: _reply(LOGIC, "Logic", {"L.sol": LOGIC_SOURCE}),
        }
    )
    scan = scan_deployed_contract(TOP, get=server)
    assert [(item.role, item.forwards_calls) for item in scan.scanned] == [
        ("contract", True),
        ("implementation", False),
    ]
    assert scan.forwards_to_unscanned_code is False
    report = build_address_report(scan)
    assert FORWARDS_NOTE not in report.summary
    assert "delegatecall" not in report.summary
    assert len(report.findings) == 1


def test_address_whose_implementation_is_not_verified_keeps_its_own_note() -> None:
    server = Server({TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[GONE])})
    scan = scan_deployed_contract(TOP, get=server)
    assert scan.unavailable == ((GONE, audit_module.NOT_VERIFIED),)
    assert scan.forwards_to_unscanned_code is False
    summary = build_address_report(scan).summary
    assert f"Implementation {GONE} was not scanned" in summary
    assert FORWARDS_NOTE not in summary


def test_implementation_that_forwards_in_its_turn_is_code_not_scanned() -> None:
    server = Server(
        {
            TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[LOGIC]),
            LOGIC: _reply(LOGIC, "Adapter", {"A.sol": ADAPTER}, implementations=[SECOND]),
            SECOND: _reply(SECOND, "Logic", {"L.sol": LOGIC_SOURCE}),
        }
    )
    scan = scan_deployed_contract(TOP, get=server)
    assert [item.contract.address for item in scan.scanned] == [TOP, LOGIC]
    assert scan.forwards_to_unscanned_code is True
    assert build_address_report(scan).summary.endswith(FORWARDS_NOTE)


def test_address_that_does_not_forward_gets_no_note() -> None:
    server = Server({TOP: _reply(TOP, "Logic", {"L.sol": LOGIC_SOURCE})})
    scan = scan_deployed_contract(TOP, get=server)
    assert scan.forwards_to_unscanned_code is False
    assert FORWARDS_NOTE not in build_address_report(scan).summary
    assert DeployedScan(1, TOP, (), ()).forwards_to_unscanned_code is False


def test_implementations_not_followed_still_says_the_contract_forwards() -> None:
    server = Server({TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[LOGIC])})
    scan = scan_deployed_contract(TOP, follow_implementations=False, get=server)
    assert [item.contract.address for item in scan.scanned] == [TOP]
    assert scan.forwards_to_unscanned_code is True
    assert build_address_report(scan).summary.endswith(FORWARDS_NOTE)


# --- The verdict ----------------------------------------------------------------------------------


def _contract(
    *answers: str,
    address: str = TOP,
    role: str = "contract",
    forwards_calls: bool | None = None,
) -> SurveyedContract:
    stored: dict[str, Any] = {
        "address": address,
        "role": role,
        "name": "Proxy",
        "match": "exact_match",
        "sources_published": 1,
        "sources_scanned": 1,
        "sources_digest": "0" * 64,
        "entry_points_found": True,
        "sinks": [
            {"source": "P.sol", "line": line, "pattern": "ecrecover", "signer_support": answer}
            for line, answer in enumerate(answers, start=1)
        ],
    }
    if forwards_calls is not None:
        stored["forwards_calls"] = forwards_calls
    return SurveyedContract.model_validate(stored)


NOT_VERIFIED = [UnscannedImplementation(address=GONE, status=Status.NOT_VERIFIED)]


@pytest.mark.parametrize(
    ("answers", "plain", "forwarding", "scope"),
    [
        ([], Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED, None),
        (["NOT_REACHED"], Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED, None),
        (["NOT_APPLICABLE"], Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED, None),
        (["CONTRACT_ONLY"], Verdict.CONTRACT_SIGNERS_ACCEPTED, Verdict.UNDETERMINED, None),
        (["KEY_OR_CONTRACT"], Verdict.CONTRACT_SIGNERS_ACCEPTED, Verdict.UNDETERMINED, None),
        (["CALLEE_DECIDES"], Verdict.UNDETERMINED, Verdict.UNDETERMINED, None),
        (["KEY_ONLY"], Verdict.KEY_ONLY_PATH, Verdict.KEY_ONLY_PATH, KeyOnlyScope.SOME_CHECKS),
        (
            ["KEY_ONLY", "NOT_REACHED"],
            Verdict.KEY_ONLY_PATH,
            Verdict.KEY_ONLY_PATH,
            KeyOnlyScope.SOME_CHECKS,
        ),
    ],
)
def test_contract_that_forwards_with_no_implementation_is_never_said_to_check_nothing(
    answers: list[str], plain: Verdict, forwarding: Verdict, scope: KeyOnlyScope | None
) -> None:
    assert verdict_of([_contract(*answers, forwards_calls=False)], []) == plain
    assert verdict_of([_contract(*answers)], []) == plain
    forwarder = [_contract(*answers, forwards_calls=True)]
    assert verdict_of(forwarder, []) == forwarding
    assert key_only_scope(forwarder, []) is scope
    assert code_not_scanned(forwarder, []) is True
    assert code_not_scanned([_contract(*answers)], []) is False


@pytest.mark.parametrize(
    ("answers", "verdict", "scope"),
    [
        ([], Verdict.NO_SIGNATURE_CHECK, None),
        (["CONTRACT_ONLY"], Verdict.CONTRACT_SIGNERS_ACCEPTED, None),
        (["KEY_ONLY"], Verdict.KEY_ONLY_PATH, KeyOnlyScope.EVERY_CHECK),
        (["KEY_ONLY", "KEY_OR_CONTRACT"], Verdict.KEY_ONLY_PATH, KeyOnlyScope.SOME_CHECKS),
    ],
)
def test_proxy_whose_implementation_was_scanned_is_judged_by_its_answers(
    answers: list[str], verdict: Verdict, scope: KeyOnlyScope | None
) -> None:
    contracts = [
        _contract(forwards_calls=True),
        _contract(*answers, address=LOGIC, role="implementation", forwards_calls=False),
    ]
    assert code_not_scanned(contracts, []) is False
    assert verdict_of(contracts, []) == verdict
    assert key_only_scope(contracts, []) is scope


@pytest.mark.parametrize("top_forwards", [True, False])
def test_implementation_that_forwards_leaves_the_address_undetermined(top_forwards: bool) -> None:
    contracts = [
        _contract(forwards_calls=top_forwards),
        _contract(address=LOGIC, role="implementation", forwards_calls=True),
    ]
    assert code_not_scanned(contracts, []) is True
    assert verdict_of(contracts, []) == Verdict.UNDETERMINED
    with_key = [contracts[0], _contract("KEY_ONLY", address=LOGIC, role="implementation")]
    assert key_only_scope(with_key, []) is KeyOnlyScope.EVERY_CHECK
    forwarding_key = [
        contracts[0],
        _contract("KEY_ONLY", address=LOGIC, role="implementation", forwards_calls=True),
    ]
    assert verdict_of(forwarding_key, []) == Verdict.KEY_ONLY_PATH
    assert key_only_scope(forwarding_key, []) is KeyOnlyScope.SOME_CHECKS


@pytest.mark.parametrize("forwards", [True, False])
def test_unscanned_implementation_is_code_not_scanned_either_way(forwards: bool) -> None:
    contracts = [_contract(forwards_calls=forwards)]
    assert code_not_scanned(contracts, NOT_VERIFIED) is True
    assert verdict_of(contracts, NOT_VERIFIED) == Verdict.UNDETERMINED


def test_nothing_scanned_is_not_code_not_scanned() -> None:
    assert code_not_scanned([], []) is False
    assert verdict_of([], []) == Verdict.NOT_SCANNED


# --- The stored record ----------------------------------------------------------------------------


def test_forwards_calls_defaults_to_false_and_round_trips() -> None:
    assert _contract().forwards_calls is False
    assert SurveyedContract.model_fields["forwards_calls"].default is False
    for value in (True, False):
        contract = _contract(forwards_calls=value)
        stored = contract.model_dump_json()
        assert json.loads(stored)["forwards_calls"] is value
        assert SurveyedContract.model_validate_json(stored) == contract


@pytest.mark.parametrize("value", ["perhaps", "", 2, -1, 0.5, None, [], {}, [True]])
def test_forwards_calls_must_be_a_boolean(value: object) -> None:
    stored = json.loads(_contract().model_dump_json())
    stored["forwards_calls"] = value
    with pytest.raises(ValidationError, match="forwards_calls"):
        SurveyedContract.model_validate(stored)


def test_surveyed_contract_still_refuses_an_unknown_field() -> None:
    stored = json.loads(_contract(forwards_calls=True).model_dump_json())
    stored["forwards"] = True
    with pytest.raises(ValidationError, match="forwards"):
        SurveyedContract.model_validate(stored)


def _stored_record(verdict: str, *, forwards_calls: bool | None) -> dict[str, Any]:
    contract = json.loads(_contract().model_dump_json())
    del contract["forwards_calls"]
    if forwards_calls is not None:
        contract["forwards_calls"] = forwards_calls
    return {
        "rank": 1,
        "address": TOP,
        "transactions": 10,
        "status": "SCANNED",
        "verdict": verdict,
        "contracts": [contract],
        "unscanned": [],
    }


def test_record_written_before_the_answer_existed_still_loads() -> None:
    record = SurveyRecord.model_validate(_stored_record("NO_SIGNATURE_CHECK", forwards_calls=None))
    assert record.verdict == Verdict.NO_SIGNATURE_CHECK
    assert record.contracts[0].forwards_calls is False
    assert record.code_not_scanned is False


def test_record_of_a_forwarder_cannot_be_stored_as_checking_nothing() -> None:
    with pytest.raises(ValidationError, match="verdict does not follow from the answers"):
        SurveyRecord.model_validate(_stored_record("NO_SIGNATURE_CHECK", forwards_calls=True))
    record = SurveyRecord.model_validate(_stored_record("UNDETERMINED", forwards_calls=True))
    assert record.code_not_scanned is True
    assert record.key_only_scope is None
    with pytest.raises(ValidationError, match="verdict does not follow from the answers"):
        SurveyRecord.model_validate(_stored_record("UNDETERMINED", forwards_calls=False))


def test_code_not_scanned_is_worked_out_and_not_stored() -> None:
    record = SurveyRecord.model_validate(_stored_record("UNDETERMINED", forwards_calls=True))
    stored = json.loads(record.model_dump_json())
    assert "code_not_scanned" not in stored
    stored["code_not_scanned"] = True
    with pytest.raises(ValidationError, match="code_not_scanned"):
        SurveyRecord.model_validate(stored)


# --- One address, fetched and surveyed ------------------------------------------------------------

ENTRY = SelectionEntry(rank=1, address=TOP, transactions=10)


@pytest.mark.parametrize(("contract", "sources", "_declaring"), SEEN)
def test_each_contract_that_was_missed_is_now_undetermined(
    contract: str, sources: dict[str, str], _declaring: str
) -> None:
    server = Server({TOP: _reply(TOP, contract, sources)})
    record = survey_address(ENTRY, 1, get=server)
    assert record.status == Status.SCANNED
    assert record.verdict == Verdict.UNDETERMINED
    assert [(item.name, item.forwards_calls) for item in record.contracts] == [(contract, True)]
    assert record.unscanned == []
    assert record.code_not_scanned is True
    assert summarise([record]).verdicts[Verdict.UNDETERMINED] == 1
    assert summarise([record]).verdicts[Verdict.NO_SIGNATURE_CHECK] == 0


def test_same_contract_without_the_delegatecall_is_said_to_check_nothing() -> None:
    quiet = SAFE_PROXY.replace("delegatecall(gas, masterCopy, 0,", "call(gas, masterCopy, 0, 0,")
    record = survey_address(ENTRY, 1, get=Server({TOP: _reply(TOP, "Proxy", {"P.sol": quiet})}))
    assert record.verdict == Verdict.NO_SIGNATURE_CHECK
    assert record.contracts[0].forwards_calls is False


def test_proxy_with_a_scanned_implementation_takes_the_implementation_s_verdict() -> None:
    server = Server(
        {
            TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[LOGIC]),
            LOGIC: _reply(LOGIC, "Logic", {"L.sol": LOGIC_SOURCE}),
        }
    )
    record = survey_address(ENTRY, 1, get=server)
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert record.key_only_scope is KeyOnlyScope.EVERY_CHECK
    assert record.code_not_scanned is False
    plain = Server(
        {
            TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[LOGIC]),
            LOGIC: _reply(LOGIC, "Logic", {"L.sol": PLAIN_LOGIC}),
        }
    )
    assert survey_address(ENTRY, 1, get=plain).verdict == Verdict.NO_SIGNATURE_CHECK


def test_forwarder_with_its_own_key_only_check_keeps_the_path_and_narrows_the_scope() -> None:
    source = SAFE_PROXY.replace(
        "    function ()\n",
        "    function check(bytes32 h, address a) external pure {\n"
        "        require(ecrecover(h, 27, bytes32(0), bytes32(0)) == a);\n"
        "    }\n"
        "    function ()\n",
    )
    record = survey_address(ENTRY, 1, get=Server({TOP: _reply(TOP, "Proxy", {"P.sol": source})}))
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert record.key_only_scope is KeyOnlyScope.SOME_CHECKS


def test_record_of_a_scan_carries_the_answer_of_each_contract() -> None:
    server = Server(
        {
            TOP: _reply(TOP, "Proxy", {"Proxy.sol": SAFE_PROXY}, implementations=[LOGIC, GONE]),
            LOGIC: _reply(LOGIC, "Logic", {"L.sol": LOGIC_SOURCE}),
        }
    )
    record = record_of(ENTRY, scan_deployed_contract(TOP, get=server))
    assert [(item.role, item.forwards_calls) for item in record.contracts] == [
        ("contract", True),
        ("implementation", False),
    ]
    assert [item.address for item in record.unscanned] == [GONE]
    assert record.code_not_scanned is True


def test_survey_of_a_forwarder_round_trips() -> None:
    record = survey_address(ENTRY, 1, get=Server({TOP: _reply(TOP, "Adapter", {"A.sol": ADAPTER})}))
    stored = record.model_dump_json()
    assert SurveyRecord.model_validate_json(stored) == record
    assert json.loads(stored)["contracts"][0]["forwards_calls"] is True
    assert "forwards_calls" in Survey.model_json_schema()["$defs"]["SurveyedContract"]["properties"]
