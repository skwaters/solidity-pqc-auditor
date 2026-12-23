"""Surveying a list of deployed contracts (issue #146). No test makes a network call."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from deployed import survey as survey_module
from deployed.selection import Selection
from deployed.sourcify import MAX_IMPLEMENTATIONS, Reply, RequestFailedError, contract_url
from deployed.survey import (
    ACCEPTING,
    ATTEMPTS,
    KEPT_PATH_PARTS,
    MAX_PATTERN_CHARS,
    UNSETTLED,
    KeyOnlyScope,
    Status,
    Survey,
    SurveyedContract,
    SurveyError,
    SurveyRecord,
    SurveySink,
    SurveySummary,
    UnscannedImplementation,
    Verdict,
    key_only_scope,
    main,
    public_source_name,
    read_selection,
    record_of,
    run_survey,
    sources_digest,
    summarise,
    survey_address,
    verdict_of,
)
from scanner.limits import MAX_SOURCE_NAME_CHARS, MAX_UNTRUSTED_FINDINGS
from schemas.audit_schema import MAX_SIGNER_NOTE_CHARS, SignerSupport


def _address(number: int) -> str:
    return "0x" + f"{number:040x}"


KEY, BOTH, ASK, CALLEE, UNREACHED, PRECOMPILE, EMPTY, OUTSIDE = (
    _address(number) for number in range(1, 9)
)
PROXY, LOGIC, GONE, VYPER, LOST, LOCAL = (_address(number) for number in range(11, 17))

# Never the name of a function, so it can only reach a record by a source being copied.
BODY_MARKER = "bytes32(0xfeedface)"

TOKEN_SOURCE = (
    'import "./lib/ECDSA.sol";\n'
    "contract Token {\n"
    "    function permit(bytes32 h, bytes memory s) external pure {\n"
    "        ECDSA.recover(h, s);\n"
    "    }\n"
    "}\n"
)
RECOVER_SOURCE = (
    "library ECDSA {\n"
    "    function recover(bytes32 h, bytes memory s) internal pure returns (address) {\n"
    f"        return ecrecover(h, 27, {BODY_MARKER}, bytes32(0));\n"
    "    }\n"
    "}\n"
)
TOKEN_SOURCES = {"src/Token.sol": TOKEN_SOURCE, "src/lib/ECDSA.sol": RECOVER_SOURCE}
BOTH_SOURCE = (
    "contract Wallet {\n"
    "    function check(address a, bytes32 h, bytes memory s) external view {\n"
    "        if (a.code.length == 0) { require(ecrecover(h, 27, bytes32(0), bytes32(0)) == a); }\n"
    "        else { require(IERC1271(a).isValidSignature(h, s) == 0x1626ba7e); }\n"
    "    }\n"
    "}\n"
)
ASK_SOURCE = (
    "contract Asker {\n"
    "    function check(address a, bytes32 h, bytes memory s) external view {\n"
    "        require(IERC1271(a).isValidSignature(h, s) == 0x1626ba7e);\n"
    "    }\n"
    "}\n"
)
CALLEE_SOURCE = (
    "contract Router {\n"
    "    function pull(IERC20Permit t, address o, uint8 v, bytes32 r, bytes32 s) external {\n"
    "        t.permit(o, address(this), 1, 2, v, r, s);\n"
    "    }\n"
    "}\n"
)
UNREACHED_SOURCE = (
    "library Keys {\n"
    "    function recover(bytes32 h) internal pure returns (address) {\n"
    "        return ecrecover(h, 27, bytes32(0), bytes32(0));\n"
    "    }\n"
    "}\n"
    "contract Plain {\n"
    "    function f() external {}\n"
    "}\n"
)
PRECOMPILE_SOURCE = (
    "contract Math {\n"
    "    function pow(bytes memory input) external { address(0x05).staticcall(input); }\n"
    "}\n"
)
EMPTY_SOURCE = "contract Empty {\n    function f() external {}\n}\n"
OUTSIDE_SOURCE = (
    "contract Odd {\n    address signer = ecrecover(HASH, 27, bytes32(0), bytes32(0));\n}\n"
)
PROXY_SOURCE = "contract Proxy {\n    fallback() external payable {}\n}\n"
LOST_SOURCE = (
    "contract Other {\n"
    "    function recover(bytes32 h) public pure returns (address) {\n"
    "        return ecrecover(h, 27, bytes32(0), bytes32(0));\n"
    "    }\n"
    "}\n"
)


def _reply(
    address: str,
    name: str,
    sources: dict[str, str],
    *,
    implementations: list[str] | None = None,
    match: str = "exact_match",
    language: str = "Solidity",
) -> Reply:
    record = {
        "match": match,
        "chainId": "1",
        "address": address,
        "sources": {key: {"content": text} for key, text in sources.items()},
        "compilation": {
            "language": language,
            "name": name,
            "fullyQualifiedName": f"{next(iter(sources))}:{name}",
            "compilerSettings": {"remappings": []},
        },
        "proxyResolution": {
            "isProxy": bool(implementations),
            "implementations": [{"address": item} for item in implementations or []],
        },
    }
    return Reply(status=200, body=json.dumps(record).encode("utf-8"))


MISSING = Reply(status=404, body=b'{"match": null}')

REPLIES: dict[str, Reply] = {
    KEY: _reply(KEY, "Token", TOKEN_SOURCES),
    BOTH: _reply(BOTH, "Wallet", {"Wallet.sol": BOTH_SOURCE}, match="match"),
    ASK: _reply(ASK, "Asker", {"Asker.sol": ASK_SOURCE}),
    CALLEE: _reply(CALLEE, "Router", {"Router.sol": CALLEE_SOURCE}),
    UNREACHED: _reply(UNREACHED, "Plain", {"Plain.sol": UNREACHED_SOURCE}),
    PRECOMPILE: _reply(PRECOMPILE, "Math", {"Math.sol": PRECOMPILE_SOURCE}),
    EMPTY: _reply(EMPTY, "Empty", {"Empty.sol": EMPTY_SOURCE, "Unused.sol": "contract U {}\n"}),
    OUTSIDE: _reply(OUTSIDE, "Odd", {"Odd.sol": OUTSIDE_SOURCE}),
    PROXY: _reply(PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[LOGIC]),
    LOGIC: _reply(LOGIC, "Token", TOKEN_SOURCES),
    VYPER: _reply(VYPER, "Token", TOKEN_SOURCES, language="Vyper"),
    LOST: _reply(LOST, "Token", {"Other.sol": LOST_SOURCE}),
    LOCAL: _reply(
        LOCAL,
        "Token",
        {
            "/Users/alice/work/proj/contracts/Token.sol": TOKEN_SOURCE,
            "/Users/alice/work/proj/contracts/lib/ECDSA.sol": RECOVER_SOURCE,
        },
    ),
}


class Server:
    """Answers requests from a table and records what was asked."""

    def __init__(self, replies: dict[str, Reply] | None = None) -> None:
        table = REPLIES if replies is None else replies
        self.replies = {contract_url(1, address): reply for address, reply in table.items()}
        self.asked: list[str] = []
        self.failures: list[int] = []

    def __call__(self, url: str) -> Reply:
        self.asked.append(url)
        if self.failures:
            return Reply(status=self.failures.pop(0), body=b"")
        return self.replies.get(url, MISSING)

    @property
    def addresses(self) -> list[str]:
        return [url.split("/")[-1].split("?")[0] for url in self.asked]


def _selection(*addresses: str) -> Selection:
    count = len(addresses)
    return Selection.model_validate(
        {
            "chain_id": 1,
            "first_block": 10,
            "last_block": 30,
            "step": 10,
            "blocks_sampled": 3,
            "transactions_counted": 10_000,
            "code_block": 30,
            "skipped_without_code": 0,
            "skipped_delegations": 0,
            "entries": [
                {"rank": rank, "address": address, "transactions": 100 * (count - rank + 1)}
                for rank, address in enumerate(addresses, start=1)
            ],
        }
    )


def _record(address: str, server: Server | None = None) -> SurveyRecord:
    (entry,) = _selection(address).entries
    return survey_address(entry, 1, get=server or Server())


def _answers(record: SurveyRecord) -> list[tuple[str, str, int, str, str]]:
    return [
        (contract.role, sink.source, sink.line, sink.pattern, sink.signer_support.value)
        for contract in record.contracts
        for sink in contract.sinks
    ]


# --- One address ----------------------------------------------------------------------------------


def test_contract_with_a_key_only_check_is_recorded_with_its_answers() -> None:
    record = _record(KEY)
    assert (record.rank, record.address, record.transactions) == (1, KEY, 100)
    assert (record.status, record.verdict) == (Status.SCANNED, Verdict.KEY_ONLY_PATH)
    assert record.unscanned == []
    (contract,) = record.contracts
    assert contract.model_dump(exclude={"sinks"}) == {
        "address": KEY,
        "role": "contract",
        "name": "Token",
        "match": "exact_match",
        "sources_published": 2,
        "sources_scanned": 2,
        "sources_digest": sources_digest(TOKEN_SOURCES),
        "entry_points_found": True,
        "forwards_calls": False,
    }
    assert _answers(record) == [
        ("contract", "src/Token.sol", 4, "ECDSA.", "KEY_ONLY"),
        ("contract", "src/lib/ECDSA.sol", 3, "ecrecover", "KEY_ONLY"),
    ]
    assert "Function permit reaches this line" in contract.sinks[1].note


@pytest.mark.parametrize(
    ("address", "verdict", "answers"),
    [
        (BOTH, Verdict.CONTRACT_SIGNERS_ACCEPTED, ["KEY_OR_CONTRACT", "KEY_OR_CONTRACT"]),
        (ASK, Verdict.CONTRACT_SIGNERS_ACCEPTED, ["CONTRACT_ONLY"]),
        (CALLEE, Verdict.UNDETERMINED, ["CALLEE_DECIDES"]),
        (OUTSIDE, Verdict.UNDETERMINED, ["NOT_ASSESSED"]),
        (UNREACHED, Verdict.NO_SIGNATURE_CHECK, ["NOT_REACHED"]),
        (PRECOMPILE, Verdict.NO_SIGNATURE_CHECK, ["NOT_APPLICABLE"]),
        (EMPTY, Verdict.NO_SIGNATURE_CHECK, []),
    ],
)
def test_verdict_of_a_scanned_contract_follows_its_answers(
    address: str, verdict: Verdict, answers: list[str]
) -> None:
    record = _record(address)
    assert (record.status, record.verdict) == (Status.SCANNED, verdict)
    assert [answer for *_rest, answer in _answers(record)] == answers


def test_kind_of_match_and_source_counts_are_kept() -> None:
    assert _record(BOTH).contracts[0].match == "match"
    unused = _record(EMPTY).contracts[0]
    assert (unused.sources_published, unused.sources_scanned) == (2, 1)


def test_proxy_is_recorded_with_its_implementation() -> None:
    server = Server()
    record = _record(PROXY, server)
    assert (record.status, record.verdict) == (Status.SCANNED, Verdict.KEY_ONLY_PATH)
    assert [(item.address, item.role, item.name) for item in record.contracts] == [
        (PROXY, "contract", "Proxy"),
        (LOGIC, "implementation", "Token"),
    ]
    assert [role for role, *_rest in _answers(record)] == ["implementation"] * 2
    assert server.addresses == [PROXY, LOGIC]


def test_proxy_whose_implementation_is_not_verified_is_undetermined() -> None:
    replies = {PROXY: _reply(PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[GONE])}
    record = _record(PROXY, Server(replies))
    assert (record.status, record.verdict) == (Status.SCANNED, Verdict.UNDETERMINED)
    assert [item.address for item in record.contracts] == [PROXY]
    assert record.unscanned == [UnscannedImplementation(address=GONE, status=Status.NOT_VERIFIED)]


def test_proxy_whose_implementation_cannot_be_used_is_undetermined() -> None:
    replies = {
        PROXY: _reply(PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[VYPER]),
        VYPER: REPLIES[VYPER],
    }
    record = _record(PROXY, Server(replies))
    assert record.verdict == Verdict.UNDETERMINED
    assert record.unscanned == [UnscannedImplementation(address=VYPER, status=Status.NOT_USABLE)]


def test_key_only_path_stands_even_when_an_implementation_was_not_scanned() -> None:
    replies = {
        PROXY: _reply(PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[LOGIC, GONE]),
        LOGIC: REPLIES[LOGIC],
    }
    record = _record(PROXY, Server(replies))
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert [item.address for item in record.unscanned] == [GONE]


def test_address_that_is_not_verified_is_recorded_as_not_scanned() -> None:
    record = _record(GONE)
    assert record == SurveyRecord(
        rank=1,
        address=GONE,
        transactions=100,
        status=Status.NOT_VERIFIED,
        verdict=Verdict.NOT_SCANNED,
    )
    assert (record.contracts, record.unscanned) == ([], [])


def test_address_whose_source_cannot_be_used_is_recorded_as_not_scanned() -> None:
    record = _record(VYPER)
    assert (record.status, record.verdict) == (Status.NOT_USABLE, Verdict.NOT_SCANNED)
    assert record.contracts == []


def test_contract_whose_own_functions_were_not_found_is_undetermined() -> None:
    record = _record(LOST)
    assert record.contracts[0].entry_points_found is False
    assert [answer for *_rest, answer in _answers(record)] == ["KEY_ONLY"]
    assert record.verdict == Verdict.UNDETERMINED


def test_request_without_an_answer_is_tried_again() -> None:
    server = Server()
    server.failures = [503] * (ATTEMPTS - 1)
    assert _record(KEY, server).verdict == Verdict.KEY_ONLY_PATH
    assert server.addresses == [KEY] * ATTEMPTS


def test_request_that_never_gets_an_answer_raises_after_the_last_try() -> None:
    server = Server()
    server.failures = [500] * ATTEMPTS
    with pytest.raises(RequestFailedError, match="Sourcify answered with status 500"):
        _record(KEY, server)
    assert server.addresses == [KEY] * ATTEMPTS
    assert ATTEMPTS >= 2


def test_failed_request_for_an_implementation_is_tried_again_from_the_proxy() -> None:
    server = Server()
    original = server.replies[contract_url(1, LOGIC)]
    calls = {"logic": 0}

    def get(url: str) -> Reply:
        if url == contract_url(1, LOGIC):
            calls["logic"] += 1
            if calls["logic"] == 1:
                server.asked.append(url)
                return Reply(status=502, body=b"")
        return server(url)

    (entry,) = _selection(PROXY).entries
    assert survey_address(entry, 1, get=get).verdict == Verdict.KEY_ONLY_PATH
    assert server.addresses == [PROXY, LOGIC, PROXY, LOGIC]
    assert original.status == 200


def test_chain_of_the_selection_is_the_chain_asked_for() -> None:
    asked: list[str] = []

    def get(url: str) -> Reply:
        asked.append(url)
        return MISSING

    (entry,) = _selection(KEY).entries
    survey_address(entry, 8453, get=get)
    assert asked == [contract_url(8453, KEY)]


def test_survey_asks_on_the_chain_of_its_selection() -> None:
    asked: list[str] = []

    def get(url: str) -> Reply:
        asked.append(url)
        return MISSING

    selection = _selection(KEY, BOTH).model_copy(update={"chain_id": 8453})
    survey = run_survey(selection, get=get)
    assert asked == [contract_url(8453, KEY), contract_url(8453, BOTH)]
    assert survey.selection.chain_id == 8453


# --- Nothing of the source is kept ---------------------------------------------------------------


def test_no_source_text_is_kept() -> None:
    survey = run_survey(_selection(KEY, PROXY, BOTH), get=Server())
    stored = survey.model_dump_json()
    assert BODY_MARKER not in stored
    assert "feedface" not in stored
    assert "ecrecover(h" not in stored
    assert "import" not in stored
    assert set(SurveySink.model_fields) == {
        "source",
        "line",
        "pattern",
        "signer_support",
        "note",
        "order",
    }


def test_source_name_holding_a_home_directory_is_shortened() -> None:
    record = _record(LOCAL)
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert [source for _role, source, *_rest in _answers(record)] == [
        ".../proj/contracts/Token.sol",
        ".../contracts/lib/ECDSA.sol",
    ]
    stored = record.model_dump_json()
    assert "alice" not in stored
    assert "/Users" not in stored


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("contracts/Token.sol", "contracts/Token.sol"),
        ("Token.sol", "Token.sol"),
        ("@openzeppelin/contracts/utils/cryptography/ECDSA.sol", None),
        ("project:/contracts/A.sol", "project:/contracts/A.sol"),
        ("lib/solmate/src/tokens/ERC20.sol", None),
        ("a\\b.sol", "a\\b.sol"),
        ("home/Home.sol", "home/Home.sol"),
        ("contracts/home/Home.sol", "contracts/home/Home.sol"),
        ("/Users/alice/dev/proj/contracts/a/Token.sol", ".../contracts/a/Token.sol"),
        ("/Users/alice/Token.sol", ".../Token.sol"),
        ("/users/alice/Token.sol", ".../Token.sol"),
        ("/HOME/alice/x/Token.sol", ".../x/Token.sol"),
        ("/home/alice/x/T.sol", ".../x/T.sol"),
        ("/home/T.sol", ".../home/T.sol"),
        ("C:\\Users\\Alice\\proj\\contracts\\T.sol", ".../proj/contracts/T.sol"),
        ("c:/Users/Alice/T.sol", ".../T.sol"),
        ("\\\\server\\share\\Users\\alice\\p\\T.sol", ".../p/T.sol"),
        ("src\\Users\\alice\\p\\q\\T.sol", ".../p/q/T.sol"),
        ("/mnt/c/Users/Alice/a/b/c/d/T.sol", ".../c/d/T.sol"),
        ("file:///Users/alice/p/T.sol", ".../p/T.sol"),
        ("Users/alice/p/q/r/T.sol", ".../q/r/T.sol"),
        ("src/home/alice/W.sol", ".../W.sol"),
        ("~/proj/T.sol", ".../proj/T.sol"),
        ("~alice/proj/T.sol", ".../proj/T.sol"),
        ("~alice/a/b/c/T.sol", ".../b/c/T.sol"),
        ("/var/www/app/contracts/T.sol", ".../app/contracts/T.sol"),
        ("D:\\work\\proj\\contracts\\a\\T.sol", ".../contracts/a/T.sol"),
        ("d:/work/proj/contracts/a/T.sol", ".../contracts/a/T.sol"),
        ("file:///srv/build/a/b/T.sol", ".../a/b/T.sol"),
        ("\\\\server\\share\\a\\b\\c\\T.sol", ".../b/c/T.sol"),
        ("\\a\\b\\c\\T.sol", ".../b/c/T.sol"),
        ("src\\home\\alice\\p\\T.sol", ".../p/T.sol"),
        ("/T.sol", ".../T.sol"),
        ("//T.sol", ".../T.sol"),
        ("/", ".../"),
    ],
)
def test_public_source_name(name: str, expected: str | None) -> None:
    shortened = public_source_name(name)
    assert shortened == (name if expected is None else expected)
    assert "alice" not in shortened.lower()
    assert len(shortened) <= len(name) + len(".../")


def test_shortened_name_keeps_a_fixed_number_of_parts() -> None:
    assert KEPT_PATH_PARTS == 3
    assert public_source_name("/a/b/c/d/e.sol") == ".../c/d/e.sol"


def test_digest_covers_every_name_and_text_in_name_order() -> None:
    expected = hashlib.sha256()
    for text in ("a.sol", "A", "b.sol", "B"):
        data = text.encode("utf-8")
        expected.update(len(data).to_bytes(8, "big") + data)
    assert sources_digest({"b.sol": "B", "a.sol": "A"}) == expected.hexdigest()
    assert sources_digest({"a.sol": "A", "b.sol": "B"}) == expected.hexdigest()


@pytest.mark.parametrize(
    "other",
    [
        {"a.sol": "A", "b.sol": "b"},
        {"a.sol": "A", "c.sol": "B"},
        {"a.sol": "A"},
        {"a.sol": "A", "b.sol": "B", "c.sol": ""},
        {"a.solA": "", "b.sol": "B"},
        {"a.sol": "Ab.solB"},
        {"a.sol": "é", "b.sol": "B"},
    ],
)
def test_digest_differs_for_a_different_set(other: dict[str, str]) -> None:
    assert sources_digest(other) != sources_digest({"a.sol": "A", "b.sol": "B"})


def test_digest_counts_bytes_not_characters() -> None:
    expected = hashlib.sha256()
    for text in ("é.sol", "ü"):
        data = text.encode("utf-8")
        expected.update(len(data).to_bytes(8, "big") + data)
    assert sources_digest({"é.sol": "ü"}) == expected.hexdigest()


# --- The verdict, from answers alone -------------------------------------------------------------


def _contract(
    *answers: str,
    address: str = KEY,
    role: str = "contract",
    entry_points_found: bool = True,
) -> SurveyedContract:
    return SurveyedContract.model_validate(
        {
            "address": address,
            "role": role,
            "name": "Token",
            "match": "exact_match",
            "sources_published": 1,
            "sources_scanned": 1,
            "sources_digest": "0" * 64,
            "entry_points_found": entry_points_found,
            "sinks": [
                {"source": "T.sol", "line": line, "pattern": "ecrecover", "signer_support": answer}
                for line, answer in enumerate(answers, start=1)
            ],
        }
    )


@pytest.mark.parametrize(
    ("answers", "verdict"),
    [
        ([], Verdict.NO_SIGNATURE_CHECK),
        (["NOT_REACHED"], Verdict.NO_SIGNATURE_CHECK),
        (["NOT_APPLICABLE"], Verdict.NO_SIGNATURE_CHECK),
        (["NOT_REACHED", "NOT_APPLICABLE"], Verdict.NO_SIGNATURE_CHECK),
        (["KEY_ONLY"], Verdict.KEY_ONLY_PATH),
        (["KEY_OR_CONTRACT", "KEY_ONLY"], Verdict.KEY_ONLY_PATH),
        (["CALLEE_DECIDES", "KEY_ONLY"], Verdict.KEY_ONLY_PATH),
        (["NOT_ASSESSED", "KEY_ONLY", "NOT_REACHED"], Verdict.KEY_ONLY_PATH),
        (["KEY_OR_CONTRACT"], Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (["CONTRACT_ONLY"], Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (["CONTRACT_ONLY", "NOT_REACHED", "NOT_APPLICABLE"], Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (["CALLEE_DECIDES"], Verdict.UNDETERMINED),
        (["CALLERS_UNKNOWN"], Verdict.UNDETERMINED),
        (["NOT_ASSESSED"], Verdict.UNDETERMINED),
        (["KEY_OR_CONTRACT", "CALLEE_DECIDES"], Verdict.UNDETERMINED),
        (["CONTRACT_ONLY", "NOT_ASSESSED"], Verdict.UNDETERMINED),
        (["NOT_REACHED", "CALLERS_UNKNOWN"], Verdict.UNDETERMINED),
    ],
)
def test_verdict_from_answers(answers: list[str], verdict: Verdict) -> None:
    assert verdict_of([_contract(*answers)], []) == verdict


def test_every_signer_answer_has_a_place_in_the_verdict() -> None:
    neither = {SignerSupport.NOT_REACHED, SignerSupport.NOT_APPLICABLE}
    assert ACCEPTING | UNSETTLED | neither | {SignerSupport.KEY_ONLY} == set(SignerSupport)
    assert ACCEPTING.isdisjoint(UNSETTLED)
    assert SignerSupport.KEY_ONLY not in ACCEPTING | UNSETTLED
    assert neither.isdisjoint(ACCEPTING | UNSETTLED)


def test_verdict_reads_every_contract_of_the_address() -> None:
    proxy = _contract(address=PROXY)
    logic = _contract("KEY_ONLY", address=LOGIC, role="implementation")
    assert verdict_of([proxy, logic], []) == Verdict.KEY_ONLY_PATH
    accepting = _contract("KEY_OR_CONTRACT", address=LOGIC, role="implementation")
    assert verdict_of([proxy, accepting], []) == Verdict.CONTRACT_SIGNERS_ACCEPTED


def test_verdict_without_a_contract_is_not_scanned() -> None:
    assert verdict_of([], []) == Verdict.NOT_SCANNED


@pytest.mark.parametrize(
    ("answers", "verdict"),
    [
        ([], Verdict.UNDETERMINED),
        (["KEY_OR_CONTRACT"], Verdict.UNDETERMINED),
        (["NOT_REACHED"], Verdict.UNDETERMINED),
        (["KEY_ONLY"], Verdict.KEY_ONLY_PATH),
    ],
)
def test_unscanned_implementation_leaves_everything_but_a_key_only_path_open(
    answers: list[str], verdict: Verdict
) -> None:
    unscanned = [UnscannedImplementation(address=GONE, status=Status.NOT_VERIFIED)]
    assert verdict_of([_contract(*answers)], unscanned) == verdict


# --- The scope of a key-only path ---------------------------------------------------------------

EVERY, SOME = KeyOnlyScope.EVERY_CHECK, KeyOnlyScope.SOME_CHECKS


@pytest.mark.parametrize(
    ("answers", "scope"),
    [
        (["KEY_ONLY"], EVERY),
        (["KEY_ONLY", "KEY_ONLY"], EVERY),
        (["KEY_ONLY", "NOT_REACHED"], EVERY),
        (["KEY_ONLY", "NOT_APPLICABLE"], EVERY),
        (["NOT_APPLICABLE", "NOT_REACHED", "KEY_ONLY"], EVERY),
        (["KEY_ONLY", "CONTRACT_ONLY"], SOME),
        (["KEY_ONLY", "KEY_OR_CONTRACT"], SOME),
        (["KEY_OR_CONTRACT", "KEY_ONLY"], SOME),
        (["KEY_ONLY", "CALLEE_DECIDES"], SOME),
        (["KEY_ONLY", "CALLERS_UNKNOWN"], SOME),
        (["KEY_ONLY", "NOT_ASSESSED"], SOME),
        (["KEY_ONLY", "NOT_REACHED", "CONTRACT_ONLY", "NOT_APPLICABLE"], SOME),
    ],
)
def test_scope_of_a_key_only_path_from_the_answers(answers: list[str], scope: KeyOnlyScope) -> None:
    contracts = [_contract(*answers)]
    assert verdict_of(contracts, []) == Verdict.KEY_ONLY_PATH
    assert key_only_scope(contracts, []) is scope


@pytest.mark.parametrize("other", sorted(SignerSupport))
def test_every_signer_answer_beside_a_key_only_one_has_a_scope(other: SignerSupport) -> None:
    """The scope is ``SOME_CHECKS`` for exactly the answers that accept or leave open."""
    scope = key_only_scope([_contract("KEY_ONLY", other.value)], [])
    assert (scope is SOME) == (other in ACCEPTING | UNSETTLED)
    assert (scope is EVERY) == (other not in ACCEPTING | UNSETTLED)


@pytest.mark.parametrize(
    "answers",
    [
        [],
        ["NOT_REACHED"],
        ["NOT_APPLICABLE"],
        ["CONTRACT_ONLY"],
        ["KEY_OR_CONTRACT"],
        ["CALLEE_DECIDES"],
        ["CALLERS_UNKNOWN"],
        ["NOT_ASSESSED"],
        ["KEY_OR_CONTRACT", "CALLEE_DECIDES"],
    ],
)
def test_address_without_a_key_only_path_has_no_scope(answers: list[str]) -> None:
    contracts = [_contract(*answers)]
    assert verdict_of(contracts, []) != Verdict.KEY_ONLY_PATH
    assert key_only_scope(contracts, []) is None


def test_address_that_was_not_scanned_has_no_scope() -> None:
    assert key_only_scope([], []) is None


def test_scope_reads_every_contract_of_the_address() -> None:
    proxy = _contract(address=PROXY)
    logic = _contract("KEY_ONLY", address=LOGIC, role="implementation")
    assert key_only_scope([proxy, logic], []) is EVERY
    asking = _contract("CONTRACT_ONLY", address=PROXY)
    assert key_only_scope([asking, logic], []) is SOME
    assert key_only_scope([logic, asking], []) is SOME


def test_unscanned_implementation_means_not_every_check_was_seen() -> None:
    unscanned = [UnscannedImplementation(address=GONE, status=Status.NOT_VERIFIED)]
    contracts = [_contract("KEY_ONLY")]
    assert verdict_of(contracts, unscanned) == Verdict.KEY_ONLY_PATH
    assert key_only_scope(contracts, unscanned) is SOME
    assert key_only_scope(contracts, []) is EVERY


@pytest.mark.parametrize("answers", [["KEY_ONLY"], ["KEY_ONLY", "CONTRACT_ONLY"]])
def test_contract_without_entry_points_has_no_scope(answers: list[str]) -> None:
    """Its verdict is undetermined whatever it holds, so there is no key-only path to scope."""
    lost = _contract(*answers, entry_points_found=False)
    assert key_only_scope([lost], []) is None
    assert key_only_scope([_contract("KEY_ONLY", address=PROXY), lost], []) is None


def test_scope_has_two_values_with_stable_names() -> None:
    assert [scope.value for scope in KeyOnlyScope] == ["EVERY_CHECK", "SOME_CHECKS"]
    assert KeyOnlyScope("EVERY_CHECK") is EVERY
    for value in ("every_check", "ALL", "", "KEY_ONLY_PATH"):
        with pytest.raises(ValueError):
            KeyOnlyScope(value)


def test_record_gives_its_scope_and_does_not_store_it() -> None:
    record = _record(KEY)
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert record.key_only_scope is EVERY
    assert record.key_only_scope is key_only_scope(record.contracts, record.unscanned)
    stored = json.loads(record.model_dump_json())
    assert "key_only_scope" not in stored
    assert SurveyRecord.model_validate(stored).key_only_scope is EVERY
    stored["key_only_scope"] = "EVERY_CHECK"
    with pytest.raises(ValidationError, match="key_only_scope"):
        SurveyRecord.model_validate(stored)


def test_record_with_an_unscanned_implementation_has_not_had_every_check_seen() -> None:
    stored = json.loads(_record(KEY).model_dump_json())
    stored["unscanned"] = [{"address": GONE, "status": "NOT_VERIFIED"}]
    record = SurveyRecord.model_validate(stored)
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert record.key_only_scope is SOME
    assert record.key_only_scope is key_only_scope(record.contracts, record.unscanned)


def test_scope_is_not_counted_in_the_stored_summary() -> None:
    """The summary's fields are unchanged, so a survey written before the scope still loads."""
    assert set(SurveySummary.model_fields) == {"addresses", "statuses", "verdicts", "sinks"} | {
        "signer_answers"
    }
    assert [verdict.value for verdict in Verdict] == [
        "KEY_ONLY_PATH",
        "CONTRACT_SIGNERS_ACCEPTED",
        "NO_SIGNATURE_CHECK",
        "UNDETERMINED",
        "NOT_SCANNED",
    ]


@pytest.mark.parametrize("answers", [["KEY_ONLY"], ["KEY_OR_CONTRACT"], ["NOT_REACHED"], []])
def test_contract_without_entry_points_is_always_undetermined(answers: list[str]) -> None:
    lost = _contract(*answers, entry_points_found=False)
    assert verdict_of([lost], []) == Verdict.UNDETERMINED
    found = _contract("KEY_ONLY", address=PROXY)
    assert verdict_of([found, lost], []) == Verdict.UNDETERMINED


# --- A whole survey -------------------------------------------------------------------------------


def test_survey_holds_one_record_per_entry_in_order_and_the_counts() -> None:
    selection = _selection(KEY, GONE, BOTH, VYPER, PROXY, EMPTY, CALLEE)
    server = Server()
    survey = run_survey(selection, get=server)
    assert survey.selection == selection
    assert [(r.rank, r.address, r.verdict.value) for r in survey.records] == [
        (1, KEY, "KEY_ONLY_PATH"),
        (2, GONE, "NOT_SCANNED"),
        (3, BOTH, "CONTRACT_SIGNERS_ACCEPTED"),
        (4, VYPER, "NOT_SCANNED"),
        (5, PROXY, "KEY_ONLY_PATH"),
        (6, EMPTY, "NO_SIGNATURE_CHECK"),
        (7, CALLEE, "UNDETERMINED"),
    ]
    assert survey.summary.model_dump(mode="json") == {
        "addresses": 7,
        "statuses": {"SCANNED": 5, "NOT_VERIFIED": 1, "NOT_USABLE": 1},
        "verdicts": {
            "KEY_ONLY_PATH": 2,
            "CONTRACT_SIGNERS_ACCEPTED": 1,
            "NO_SIGNATURE_CHECK": 1,
            "UNDETERMINED": 1,
            "NOT_SCANNED": 2,
        },
        "sinks": 7,
        "signer_answers": {
            "KEY_ONLY": 4,
            "CONTRACT_ONLY": 0,
            "KEY_OR_CONTRACT": 2,
            "CONTRACT_FIXED_LENGTH": 0,
            "CALLERS_UNKNOWN": 0,
            "NOT_REACHED": 0,
            "CALLEE_DECIDES": 1,
            "NOT_APPLICABLE": 0,
            "NOT_ASSESSED": 0,
        },
    }
    assert server.addresses == [KEY, GONE, BOTH, VYPER, PROXY, LOGIC, EMPTY, CALLEE]


def test_summary_of_nothing_lists_every_value_at_zero() -> None:
    summary = summarise([])
    assert (summary.addresses, summary.sinks) == (0, 0)
    assert summary.statuses == dict.fromkeys(Status, 0)
    assert summary.verdicts == dict.fromkeys(Verdict, 0)
    assert summary.signer_answers == dict.fromkeys(SignerSupport, 0)


def test_failed_request_stops_the_survey_with_no_partial_result() -> None:
    server = Server()
    server.replies[contract_url(1, BOTH)] = Reply(status=500, body=b"")
    told: list[str] = []
    with pytest.raises(RequestFailedError):
        run_survey(_selection(KEY, BOTH, ASK), get=server, progress=told.append)
    assert told == ["1 of 3: KEY_ONLY_PATH"]
    assert ASK not in server.addresses


def test_pause_is_taken_between_addresses_and_not_before_the_first() -> None:
    waits: list[float] = []
    run_survey(_selection(KEY, BOTH, ASK), get=Server(), pause_seconds=0.25, sleep=waits.append)
    assert waits == [0.25, 0.25]
    run_survey(_selection(KEY, BOTH, ASK), get=Server(), sleep=waits.append)
    assert waits == [0.25, 0.25]


@pytest.mark.parametrize("pause", [-0.1, 60.1, float("nan"), float("inf"), True])
def test_pause_outside_its_limits_is_refused(pause: Any) -> None:
    server = Server()
    with pytest.raises(SurveyError, match="pause_seconds must be between 0 and 60"):
        run_survey(_selection(KEY), get=server, pause_seconds=pause)
    assert server.asked == []


def test_progress_is_told_for_each_address() -> None:
    told: list[str] = []
    run_survey(_selection(KEY, GONE), get=Server(), progress=told.append)
    assert told == ["1 of 2: KEY_ONLY_PATH", "2 of 2: NOT_SCANNED"]


# --- The stored survey ----------------------------------------------------------------------------


def _survey() -> Survey:
    return run_survey(_selection(KEY, GONE, PROXY, BOTH), get=Server())


def test_survey_round_trips_through_json() -> None:
    survey = _survey()
    again = Survey.model_validate_json(survey.model_dump_json(indent=2))
    assert again == survey
    assert again.records[2].contracts[1].sinks[0].signer_support is SignerSupport.KEY_ONLY
    assert again.records[1].status is Status.NOT_VERIFIED


def test_stored_survey_uses_plain_names_for_every_value() -> None:
    stored = json.loads(_survey().model_dump_json())
    assert stored["records"][0]["status"] == "SCANNED"
    assert stored["records"][0]["verdict"] == "KEY_ONLY_PATH"
    assert stored["records"][0]["contracts"][0]["sinks"][0]["signer_support"] == "KEY_ONLY"
    assert set(stored) == {"selection", "records", "summary"}


@pytest.mark.parametrize(
    "path",
    [
        (),
        ("selection",),
        ("summary",),
        ("records", 0),
        ("records", 0, "contracts", 0),
        ("records", 0, "contracts", 0, "sinks", 0),
    ],
)
def test_unknown_field_is_refused_at_every_level(path: tuple[str | int, ...]) -> None:
    stored = json.loads(_survey().model_dump_json())
    target: Any = stored
    for key in path:
        target = target[key]
    target["extra"] = 1
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        Survey.model_validate(stored)


def test_unknown_field_is_refused_on_an_unscanned_implementation() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        UnscannedImplementation.model_validate(
            {"address": GONE, "status": "NOT_VERIFIED", "reason": "x"}
        )


def _stored() -> dict[str, Any]:
    stored: dict[str, Any] = json.loads(_survey().model_dump_json())
    return stored


def test_records_must_follow_the_selection() -> None:
    for change in ("drop", "swap", "rank", "transactions", "address"):
        stored = _stored()
        records = stored["records"]
        if change == "drop":
            records.pop()
        elif change == "swap":
            records[0], records[1] = records[1], records[0]
        elif change == "rank":
            records[1]["rank"] = 9
        elif change == "transactions":
            records[1]["transactions"] += 1
        else:
            records[1]["address"] = _address(99)
        stored["summary"] = summarise(
            [SurveyRecord.model_validate(record) for record in records]
        ).model_dump(mode="json")
        with pytest.raises(ValidationError, match="records must follow the entries"):
            Survey.model_validate(stored)


@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        (None, "addresses", 5),
        (None, "sinks", 0),
        ("statuses", "SCANNED", 4),
        ("verdicts", "KEY_ONLY_PATH", 1),
        ("signer_answers", "KEY_ONLY", 0),
    ],
)
def test_summary_must_follow_the_records(section: str | None, key: str, value: int) -> None:
    stored = _stored()
    target = stored["summary"] if section is None else stored["summary"][section]
    assert target[key] != value
    target[key] = value
    with pytest.raises(ValidationError, match="summary does not follow from the records"):
        Survey.model_validate(stored)


def test_summary_with_a_value_left_out_does_not_follow_the_records() -> None:
    stored = _stored()
    del stored["summary"]["verdicts"]["UNDETERMINED"]
    with pytest.raises(ValidationError, match="summary does not follow from the records"):
        Survey.model_validate(stored)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("addresses", -1, "greater than or equal to 0"),
        ("sinks", -1, "greater than or equal to 0"),
        ("statuses", {"OTHER": 1}, "Input should be"),
        ("verdicts", {"OTHER": 1}, "Input should be"),
        ("signer_answers", {"OTHER": 1}, "Input should be"),
        ("statuses", {"SCANNED": "many"}, "valid integer"),
    ],
)
def test_summary_that_breaks_a_rule_is_refused(field: str, value: object, message: str) -> None:
    stored = summarise([]).model_dump(mode="json")
    stored[field] = value
    with pytest.raises(ValidationError, match=message):
        SurveySummary.model_validate(stored)


@pytest.mark.parametrize("field", ["addresses", "statuses", "verdicts", "sinks", "signer_answers"])
def test_every_summary_field_is_required(field: str) -> None:
    stored = summarise([]).model_dump(mode="json")
    del stored[field]
    with pytest.raises(ValidationError, match="Field required"):
        SurveySummary.model_validate(stored)


# --- One record -----------------------------------------------------------------------------------


def _scanned_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = json.loads(_record(PROXY).model_dump_json())
    record.update(overrides)
    return record


def _not_scanned_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = json.loads(_record(GONE).model_dump_json())
    record.update(overrides)
    return record


def test_records_as_stored_are_valid() -> None:
    assert SurveyRecord.model_validate(_scanned_record()) == _record(PROXY)
    assert SurveyRecord.model_validate(_not_scanned_record()) == _record(GONE)


def _implementation(address: str) -> dict[str, Any]:
    stored: dict[str, Any] = json.loads(
        _contract(address=address, role="implementation").model_dump_json()
    )
    return stored


@pytest.mark.parametrize(
    ("record", "message"),
    [
        (_scanned_record(rank=0), "greater than or equal to 1"),
        (_scanned_record(transactions=0), "greater than or equal to 1"),
        (_scanned_record(address=PROXY.upper()), "40 lowercase hexadecimal"),
        (_scanned_record(address=PROXY[:-1]), "40 lowercase hexadecimal"),
        (_scanned_record(address=PROXY + "\n"), "40 lowercase hexadecimal"),
        (_scanned_record(status="DONE"), "Input should be"),
        (_scanned_record(verdict="FINE"), "Input should be"),
        (_scanned_record(verdict="CONTRACT_SIGNERS_ACCEPTED"), "verdict does not follow"),
        (_scanned_record(verdict="NOT_SCANNED"), "verdict does not follow"),
        (_scanned_record(contracts=[]), "a scanned address holds its contract"),
        (_scanned_record(address=LOGIC), "the first contract must be the one at the address"),
        (
            _scanned_record(contracts=list(reversed(_scanned_record()["contracts"]))),
            "the first contract must be the one at the address",
        ),
        (
            _scanned_record(
                contracts=[
                    {**_scanned_record()["contracts"][0], "role": "implementation"},
                    _scanned_record()["contracts"][1],
                ]
            ),
            "the first contract must be the one at the address",
        ),
        (
            _scanned_record(contracts=[_scanned_record()["contracts"][0]] * 2),
            "every contract after the first must be an implementation",
        ),
        (
            _scanned_record(contracts=[*_scanned_record()["contracts"], _implementation(LOGIC)]),
            "a contract is listed twice",
        ),
        (
            _scanned_record(unscanned=[{"address": LOGIC, "status": "NOT_VERIFIED"}]),
            "a contract is listed twice",
        ),
        (
            _scanned_record(unscanned=[{"address": GONE, "status": "NOT_VERIFIED"}] * 2),
            "a contract is listed twice",
        ),
        (
            _scanned_record(unscanned=[{"address": GONE, "status": "SCANNED"}]),
            "cannot be SCANNED",
        ),
        (
            _scanned_record(unscanned=[{"address": "0x12", "status": "NOT_USABLE"}]),
            "40 lowercase hexadecimal",
        ),
        (_scanned_record(status="NOT_VERIFIED"), "an address that was not scanned holds no"),
        (
            _not_scanned_record(unscanned=[{"address": LOGIC, "status": "NOT_VERIFIED"}]),
            "an address that was not scanned holds no",
        ),
        (_not_scanned_record(verdict="NO_SIGNATURE_CHECK"), "verdict does not follow"),
        (_not_scanned_record(status="SCANNED"), "a scanned address holds its contract"),
    ],
)
def test_record_that_breaks_a_rule_is_refused(record: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        SurveyRecord.model_validate(record)


@pytest.mark.parametrize("field", ["rank", "address", "transactions", "status", "verdict"])
def test_every_record_field_without_a_default_is_required(field: str) -> None:
    record = _not_scanned_record()
    del record[field]
    with pytest.raises(ValidationError, match="Field required"):
        SurveyRecord.model_validate(record)


def test_record_without_its_lists_holds_empty_ones() -> None:
    record = _not_scanned_record()
    del record["contracts"]
    del record["unscanned"]
    assert SurveyRecord.model_validate(record) == _record(GONE)


def test_record_holds_no_more_contracts_than_a_proxy_can_name() -> None:
    proxy = json.loads(_contract(address=PROXY).model_dump_json())
    many = [_implementation(_address(1000 + number)) for number in range(MAX_IMPLEMENTATIONS)]
    record = _scanned_record(contracts=[proxy, *many], verdict="NO_SIGNATURE_CHECK")
    assert len(SurveyRecord.model_validate(record).contracts) == MAX_IMPLEMENTATIONS + 1
    record["contracts"].append(_implementation(_address(5000)))
    with pytest.raises(ValidationError, match="at most"):
        SurveyRecord.model_validate(record)
    unscanned = [
        {"address": _address(2000 + number), "status": "NOT_USABLE"}
        for number in range(MAX_IMPLEMENTATIONS + 1)
    ]
    with pytest.raises(ValidationError, match="at most"):
        SurveyRecord.model_validate(
            _scanned_record(contracts=[proxy], unscanned=unscanned, verdict="UNDETERMINED")
        )


# --- One contract and one sink --------------------------------------------------------------------


def _stored_contract(**overrides: Any) -> dict[str, Any]:
    stored: dict[str, Any] = json.loads(_contract("KEY_ONLY").model_dump_json())
    stored.update(overrides)
    return stored


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"address": "0x" + "AB" * 20}, "40 lowercase hexadecimal"),
        ({"address": ""}, "40 lowercase hexadecimal"),
        ({"role": "proxy"}, "Input should be"),
        ({"name": ""}, "Solidity identifier"),
        ({"name": "To ken"}, "Solidity identifier"),
        ({"name": "1Token"}, "Solidity identifier"),
        ({"name": "Token\n"}, "Solidity identifier"),
        ({"name": "T" * 257}, "Solidity identifier"),
        ({"match": "partial"}, "Input should be"),
        ({"sources_published": 0}, "greater than or equal to 1"),
        ({"sources_scanned": 0}, "greater than or equal to 1"),
        ({"sources_scanned": 2}, "more sources scanned than published"),
        ({"sources_digest": "0" * 63}, "64 lowercase hexadecimal"),
        ({"sources_digest": "0" * 65}, "64 lowercase hexadecimal"),
        ({"sources_digest": "A" * 64}, "64 lowercase hexadecimal"),
        ({"sources_digest": "0" * 64 + "\n"}, "64 lowercase hexadecimal"),
        ({"entry_points_found": "perhaps"}, "valid boolean"),
        ({"sinks": {}}, "valid list"),
    ],
)
def test_contract_that_breaks_a_rule_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        SurveyedContract.model_validate(_stored_contract(**overrides))


@pytest.mark.parametrize(
    "field",
    [
        "address",
        "role",
        "name",
        "match",
        "sources_published",
        "sources_scanned",
        "sources_digest",
        "entry_points_found",
    ],
)
def test_every_contract_field_without_a_default_is_required(field: str) -> None:
    stored = _stored_contract()
    del stored[field]
    with pytest.raises(ValidationError, match="Field required"):
        SurveyedContract.model_validate(stored)


def test_contract_without_sinks_holds_an_empty_list() -> None:
    stored = _stored_contract()
    del stored["sinks"]
    assert SurveyedContract.model_validate(stored).sinks == []


def test_contract_holds_no_more_sinks_than_a_scan_can_report() -> None:
    sink = {"source": "T.sol", "line": 1, "pattern": "ecrecover", "signer_support": "KEY_ONLY"}
    full = _stored_contract(sinks=[sink] * MAX_UNTRUSTED_FINDINGS)
    assert len(SurveyedContract.model_validate(full).sinks) == MAX_UNTRUSTED_FINDINGS
    with pytest.raises(ValidationError, match="at most"):
        SurveyedContract.model_validate(
            _stored_contract(sinks=[sink] * (MAX_UNTRUSTED_FINDINGS + 1))
        )


def _sink(**overrides: Any) -> dict[str, Any]:
    sink: dict[str, Any] = {
        "source": "src/T.sol",
        "line": 3,
        "pattern": "ecrecover",
        "signer_support": "KEY_ONLY",
        "note": "Recovers the signer.",
    }
    sink.update(overrides)
    return sink


def test_sink_round_trips_and_its_note_may_be_left_out() -> None:
    sink = SurveySink.model_validate(_sink())
    assert SurveySink.model_validate_json(sink.model_dump_json()) == sink
    bare = _sink()
    del bare["note"]
    assert SurveySink.model_validate(bare).note == ""


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"source": ""}, "at least 1 character"),
        ({"source": "a" * (MAX_SOURCE_NAME_CHARS + 5)}, "at most"),
        ({"source": "a\x1b[2K.sol"}, "no control or formatting character"),
        ({"source": "a\u202e.sol"}, "no control or formatting character"),
        ({"source": "a\n.sol"}, "no control or formatting character"),
        ({"line": 0}, "greater than or equal to 1"),
        ({"line": -1}, "greater than or equal to 1"),
        ({"line": None}, "valid integer"),
        ({"pattern": ""}, "at least 1 character"),
        ({"pattern": "p" * (MAX_PATTERN_CHARS + 1)}, "at most"),
        ({"pattern": "ecrecover\x00"}, "no control or formatting character"),
        ({"signer_support": "MAYBE"}, "Input should be"),
        ({"signer_support": None}, "Input should be"),
        ({"note": "n" * (MAX_SIGNER_NOTE_CHARS + 1)}, "at most"),
        ({"note": "line\nbreak"}, "no control or formatting character"),
    ],
)
def test_sink_that_breaks_a_rule_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        SurveySink.model_validate(_sink(**overrides))


@pytest.mark.parametrize("field", ["source", "line", "pattern", "signer_support"])
def test_every_sink_field_without_a_default_is_required(field: str) -> None:
    sink = _sink()
    del sink[field]
    with pytest.raises(ValidationError, match="Field required"):
        SurveySink.model_validate(sink)


def test_sink_limits_hold_the_longest_values_a_scan_can_give() -> None:
    longest = _sink(
        source="a" * (MAX_SOURCE_NAME_CHARS + 4),
        pattern="p" * MAX_PATTERN_CHARS,
        note="n" * MAX_SIGNER_NOTE_CHARS,
    )
    assert SurveySink.model_validate(longest).line == 3


def test_record_of_a_status_holds_no_contract() -> None:
    (entry,) = _selection(KEY).entries
    assert record_of(entry, Status.NOT_USABLE).verdict == Verdict.NOT_SCANNED


# --- The command ----------------------------------------------------------------------------------


def _selection_file(tmp_path: Path, *addresses: str) -> Path:
    path = tmp_path / "selection.json"
    path.write_text(_selection(*addresses).model_dump_json(), encoding="utf-8")
    return path


def test_command_writes_the_survey(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    selection = _selection_file(tmp_path, KEY, GONE)
    out = tmp_path / "results.json"
    arguments = ["--selection", str(selection), "--out", str(out), "--pause-seconds", "0"]
    assert main(arguments, get=Server()) == 0
    written = out.read_text(encoding="utf-8")
    assert written.endswith("}\n")
    assert Survey.model_validate_json(written) == run_survey(_selection(KEY, GONE), get=Server())
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "1 of 2: KEY_ONLY_PATH" in captured.err
    assert "2 addresses written" in captured.err


def test_command_that_gets_no_answer_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    selection = _selection_file(tmp_path, KEY)
    out = tmp_path / "results.json"
    server = Server()
    server.failures = [500] * ATTEMPTS
    arguments = ["--selection", str(selection), "--out", str(out), "--pause-seconds", "0"]
    assert main(arguments, get=server) == 1
    assert not out.exists()
    assert "survey failed: Sourcify answered with status 500" in capsys.readouterr().err


def test_command_passes_the_pause(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    selection = _selection_file(tmp_path, KEY)
    server = Server()
    arguments = ["--selection", str(selection), "--out", str(tmp_path / "r"), "--pause-seconds"]
    assert main([*arguments, "61"], get=server) == 1
    assert "survey failed: pause_seconds must be between 0 and 60" in capsys.readouterr().err
    assert server.asked == []


def test_command_that_cannot_write_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    selection = _selection_file(tmp_path, GONE)
    out = tmp_path / "missing" / "results.json"
    arguments = ["--selection", str(selection), "--out", str(out), "--pause-seconds", "0"]
    assert main(arguments, get=Server()) == 1
    assert "survey not written: FileNotFoundError" in capsys.readouterr().err


def test_command_defaults() -> None:
    args = survey_module._parser().parse_args(["--selection", "s", "--out", "o"])
    assert args.pause_seconds == 0.5


@pytest.mark.parametrize("missing", ["--selection", "--out"])
def test_command_needs_its_required_arguments(missing: str, tmp_path: Path) -> None:
    arguments = ["--selection", str(_selection_file(tmp_path, KEY)), "--out", str(tmp_path / "r")]
    position = arguments.index(missing)
    del arguments[position : position + 2]
    with pytest.raises(SystemExit) as raised:
        main(arguments, get=Server())
    assert raised.value.code == 2


def test_selection_file_that_is_missing_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SurveyError) as raised:
        read_selection(tmp_path / "none.json")
    assert str(raised.value) == "the selection cannot be read: FileNotFoundError"


def test_selection_file_that_is_a_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SurveyError, match="the selection cannot be read: "):
        read_selection(tmp_path)


def test_selection_file_past_the_size_limit_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _selection_file(tmp_path, KEY)
    size = path.stat().st_size
    monkeypatch.setattr(survey_module, "MAX_SELECTION_FILE_BYTES", size)
    assert read_selection(path) == _selection(KEY)
    monkeypatch.setattr(survey_module, "MAX_SELECTION_FILE_BYTES", size - 1)
    with pytest.raises(SurveyError, match=f"the selection is larger than {size - 1} bytes"):
        read_selection(path)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json SECRET",
        b"[]",
        b'{"chain_id": 1, "note": "SECRET"}',
        b"\xff\xfe",
        b"[" * 100_000,
    ],
)
def test_file_that_is_not_a_selection_is_refused_without_repeating_it(
    content: bytes, tmp_path: Path
) -> None:
    path = tmp_path / "selection.json"
    path.write_bytes(content)
    with pytest.raises(SurveyError) as raised:
        read_selection(path)
    assert str(raised.value).startswith("the file is not a selection: ")
    assert "SECRET" not in str(raised.value)


def test_command_with_a_bad_selection_file_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "selection.json"
    path.write_text("{}", encoding="utf-8")
    server = Server()
    assert main(["--selection", str(path), "--out", str(tmp_path / "r")], get=server) == 1
    assert "survey failed: the file is not a selection" in capsys.readouterr().err
    assert server.asked == []
