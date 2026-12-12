"""Choosing a survey's contracts from a sample of blocks (issue #145). No network call is made."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections import Counter
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from deployed import selection, sourcify
from deployed.selection import (
    ATTEMPTS,
    LOOKUPS_PER_CONTRACT,
    MAX_BLOCK_NUMBER,
    MAX_BLOCKS,
    MAX_COUNT,
    MAX_RPC_RESPONSE_BYTES,
    MAX_RPC_URL_CHARS,
    MAX_STEP,
    RPC_TIMEOUT_SECONDS,
    EndpointFailedError,
    Selection,
    SelectionEntry,
    SelectionError,
    block_recipients,
    check_code,
    check_rpc_url,
    http_post,
    is_delegation,
    main,
    rank_recipients,
    rpc_call,
    sampled_blocks,
    select_contracts,
)
from deployed.sourcify import MAX_CHAIN_ID, Reply

URL = "https://node.example.org/rpc/KEY123"
# Planted in replies that must be refused; no error may repeat it.
MARKER = "SECRET\x1b[2K"
CODE = "0x6080"


def _address(number: int) -> str:
    return "0x" + f"{number:040x}"


A, B, C, D, E = (_address(number) for number in range(1, 6))
DELEGATION = "0xef0100" + "ab" * 20


class Node:
    """A JSON-RPC endpoint held in memory.

    Attributes:
        blocks: Block number to the ``to`` of each of its transactions.
        code: Address to its code. An address not listed has none.
        calls: Every request made, as ``(method, params)``.
        failures: Statuses to answer the next requests with, before any real answer.
    """

    def __init__(
        self,
        blocks: dict[int, list[str | None]],
        code: dict[str, str] | None = None,
        chain_id: object = "0x1",
    ) -> None:
        self.blocks = blocks
        self.code = code or {}
        self.chain_id = chain_id
        self.calls: list[tuple[str, list[Any]]] = []
        self.ids: list[int] = []
        self.urls: list[str] = []
        self.failures: list[int] = []
        self.replace: dict[str, Any] = {}

    def result(self, method: str, params: list[Any]) -> object:
        if method in self.replace:
            return self.replace[method]
        if method == "eth_chainId":
            return self.chain_id
        if method == "eth_getBlockByNumber":
            number = int(params[0], 16)
            return {
                "number": hex(number),
                "transactions": [{"to": to, "hash": "0x00"} for to in self.blocks[number]],
            }
        if method == "eth_getCode":
            return self.code.get(params[0], "0x")
        raise AssertionError(f"unexpected method {method}")

    def post(self, url: str, body: bytes) -> Reply:
        request = json.loads(body)
        assert request["jsonrpc"] == "2.0"
        self.urls.append(url)
        self.ids.append(request["id"])
        self.calls.append((request["method"], request["params"]))
        if self.failures:
            return Reply(status=self.failures.pop(0), body=MARKER.encode())
        result = self.result(request["method"], request["params"])
        return Reply(status=200, body=json.dumps({"id": request["id"], "result": result}).encode())

    def methods(self) -> list[str]:
        return [method for method, _params in self.calls]


def _select(node: Node, **arguments: Any) -> Selection:
    values: dict[str, Any] = {"last_block": 30, "blocks": 3, "step": 10, "count": 2}
    values.update(arguments)
    return select_contracts(URL, post=node.post, **values)


def _entries(chosen: Selection) -> list[tuple[int, str, int]]:
    return [(entry.rank, entry.address, entry.transactions) for entry in chosen.entries]


THREE_BLOCKS: dict[int, list[str | None]] = {
    10: [A, B, B, None],
    20: [B, C, A],
    30: [C, B, D],
}
ALL_CODE = {A: CODE, B: CODE, C: CODE, D: CODE}


# --- The rule ------------------------------------------------------------------------------------


def test_contracts_are_ranked_by_transactions_sent_to_them_in_the_sampled_blocks() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    chosen = _select(node, count=4)
    assert _entries(chosen) == [(1, B, 4), (2, A, 2), (3, C, 2), (4, D, 1)]
    assert chosen.model_dump(exclude={"entries"}) == {
        "chain_id": 1,
        "first_block": 10,
        "last_block": 30,
        "step": 10,
        "blocks_sampled": 3,
        "transactions_counted": 9,
        "code_block": 30,
        "skipped_without_code": 0,
        "skipped_delegations": 0,
    }


def test_only_the_sampled_blocks_are_read_each_with_its_transactions() -> None:
    node = Node({**THREE_BLOCKS, 15: [D] * 9, 40: [D] * 9}, ALL_CODE)
    _select(node)
    asked = [params for method, params in node.calls if method == "eth_getBlockByNumber"]
    assert asked == [["0xa", True], ["0x14", True], ["0x1e", True]]


def test_tie_goes_to_the_lower_address() -> None:
    node = Node({10: [C, A, B], 20: [B, C, A], 30: []}, ALL_CODE)
    assert _entries(_select(node, count=3)) == [(1, A, 2), (2, B, 2), (3, C, 2)]


def test_contract_creation_is_not_counted() -> None:
    node = Node({10: [None, None, None], 20: [A], 30: [None]}, ALL_CODE)
    chosen = _select(node, count=1)
    assert _entries(chosen) == [(1, A, 1)]
    assert chosen.transactions_counted == 1


def test_address_written_in_mixed_case_is_the_same_address() -> None:
    mixed = "0x" + "aB" * 20
    node = Node({10: [mixed], 20: [mixed.lower()], 30: [mixed.upper().replace("0X", "0x")]})
    node.code = {mixed.lower(): CODE}
    assert _entries(_select(node, count=1)) == [(1, mixed.lower(), 3)]


def test_account_without_code_is_passed_over_and_counted() -> None:
    node = Node(THREE_BLOCKS, {A: CODE, C: CODE, D: CODE})
    chosen = _select(node)
    assert _entries(chosen) == [(1, A, 2), (2, C, 2)]
    assert (chosen.skipped_without_code, chosen.skipped_delegations) == (1, 0)
    assert chosen.transactions_counted == 9


def test_delegated_account_is_passed_over_and_counted() -> None:
    node = Node(THREE_BLOCKS, {A: CODE, B: DELEGATION, C: CODE, D: CODE})
    chosen = _select(node)
    assert _entries(chosen) == [(1, A, 2), (2, C, 2)]
    assert (chosen.skipped_without_code, chosen.skipped_delegations) == (0, 1)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (DELEGATION, True),
        ("0xEF0100" + "AB" * 20, True),
        ("0xef0100" + "ab" * 19, False),
        ("0xef0100" + "ab" * 21, False),
        ("0xef0101" + "ab" * 20, False),
        ("0x" + "ab" * 23, False),
        ("0x", False),
        (CODE, False),
    ],
)
def test_delegation_is_the_marker_and_twenty_bytes(code: str, expected: bool) -> None:
    assert is_delegation(code) is expected


def test_walk_stops_as_soon_as_enough_contracts_are_found() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    _select(node, count=2)
    looked_up = [params[0] for method, params in node.calls if method == "eth_getCode"]
    assert looked_up == [B, A]


def test_code_is_read_at_the_last_block_unless_another_is_given() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    assert _select(node).code_block == 30
    assert [params for method, params in node.calls if method == "eth_getCode"] == [
        [B, "0x1e"],
        [A, "0x1e"],
    ]
    node = Node(THREE_BLOCKS, ALL_CODE)
    assert _select(node, code_block=255).code_block == 255
    assert [params[1] for method, params in node.calls if method == "eth_getCode"] == ["0xff"] * 2


def test_sample_with_too_few_contracts_is_refused() -> None:
    node = Node(THREE_BLOCKS, {A: CODE})
    with pytest.raises(SelectionError, match="only 1 of the 2 contracts asked for"):
        _select(node)


def test_walk_down_the_ranking_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selection, "LOOKUPS_PER_CONTRACT", 2)
    accounts = [_address(number) for number in range(10, 20)]
    node = Node({10: [*accounts, *accounts, A], 20: [], 30: []}, {A: CODE})
    with pytest.raises(SelectionError, match="only 0 of the 1 contracts asked for"):
        _select(node, count=1)
    assert node.methods().count("eth_getCode") == 2
    assert LOOKUPS_PER_CONTRACT >= 10


def test_chain_id_comes_from_the_endpoint() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE, chain_id="0x2105")
    assert _select(node).chain_id == 8453
    assert node.calls[0] == ("eth_chainId", [])


@pytest.mark.parametrize("chain_id", ["0x0", hex(MAX_CHAIN_ID + 1), "1", 1, None, "0x01", "0xG"])
def test_unusable_chain_id_is_refused(chain_id: object) -> None:
    node = Node(THREE_BLOCKS, ALL_CODE, chain_id=chain_id)
    with pytest.raises(SelectionError, match="chain id"):
        _select(node)


def test_rank_recipients_orders_by_count_then_address() -> None:
    assert rank_recipients(Counter({C: 1, B: 5, A: 1})) == [(B, 5), (A, 1), (C, 1)]
    assert rank_recipients(Counter()) == []


# --- The sampled blocks ---------------------------------------------------------------------------


def test_sampled_blocks_end_at_the_last_block() -> None:
    assert sampled_blocks(1000, 4, 100) == [700, 800, 900, 1000]
    assert sampled_blocks(0, 1, 1) == [0]
    assert sampled_blocks(MAX_BLOCK_NUMBER, 2, MAX_STEP)[-1] == MAX_BLOCK_NUMBER
    assert len(sampled_blocks(MAX_BLOCKS, MAX_BLOCKS, 1)) == MAX_BLOCKS


@pytest.mark.parametrize(
    ("last_block", "blocks", "step", "message"),
    [
        (-1, 1, 1, "last_block"),
        (MAX_BLOCK_NUMBER + 1, 1, 1, "last_block"),
        (True, 1, 1, "last_block"),
        (10.0, 1, 1, "last_block"),
        ("10", 1, 1, "last_block"),
        (10, 0, 1, "blocks"),
        (10, -1, 1, "blocks"),
        (10, MAX_BLOCKS + 1, 1, "blocks"),
        (10, None, 1, "blocks"),
        (10, 1, 0, "step"),
        (10, 1, -5, "step"),
        (10, 1, MAX_STEP + 1, "step"),
        (10, 1, True, "step"),
        (10, 3, 6, "before block 0"),
        (99, 2, 100, "before block 0"),
    ],
)
def test_sample_outside_its_limits_is_refused(
    last_block: Any, blocks: Any, step: Any, message: str
) -> None:
    with pytest.raises(SelectionError, match=message):
        sampled_blocks(last_block, blocks, step)


@pytest.mark.parametrize("count", [0, -1, MAX_COUNT + 1, True, 2.0, "2", None])
def test_count_outside_its_limits_is_refused(count: Any) -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    with pytest.raises(SelectionError, match=f"count must be .* between 1 and {MAX_COUNT}"):
        _select(node, count=count)
    assert node.calls == []


@pytest.mark.parametrize("code_block", [29, 0, -1, MAX_BLOCK_NUMBER + 1, True, 30.0, "30"])
def test_code_block_before_the_last_block_or_not_a_number_is_refused(code_block: Any) -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    with pytest.raises(SelectionError, match="code_block"):
        _select(node, code_block=code_block)
    assert node.calls == []


def test_code_block_that_is_true_is_not_block_one() -> None:
    node = Node({1: [A]}, ALL_CODE)
    assert _select(node, last_block=1, blocks=1, step=1, count=1, code_block=1).code_block == 1
    with pytest.raises(SelectionError, match="code_block must be a whole number"):
        _select(node, last_block=1, blocks=1, step=1, count=1, code_block=True)


@pytest.mark.parametrize("pause", [-0.1, 60.1, float("nan"), float("inf"), True])
def test_pause_outside_its_limits_is_refused(pause: Any) -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    with pytest.raises(SelectionError, match="pause_seconds"):
        _select(node, pause_seconds=pause)
    assert node.calls == []


# --- Pausing, progress and trying again -----------------------------------------------------------


def test_pause_is_taken_between_requests_and_not_before_the_first() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    waits: list[float] = []
    _select(node, pause_seconds=0.25, sleep=waits.append)
    assert waits == [0.25] * (len(node.calls) - 1)
    assert len(node.calls) == 6


def test_no_pause_means_no_wait() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    waits: list[float] = []
    _select(node, sleep=waits.append)
    assert waits == []


def test_progress_is_told_every_fifty_blocks_and_at_the_end() -> None:
    blocks: dict[int, list[str | None]] = {number: [A] for number in range(1, 121)}
    told: list[str] = []
    _select(
        Node(blocks, ALL_CODE), last_block=120, blocks=120, step=1, count=1, progress=told.append
    )
    assert told == [
        "50 of 120 blocks read",
        "100 of 120 blocks read",
        "120 of 120 blocks read",
    ]


def test_request_ids_rise_by_one_and_every_request_goes_to_the_endpoint() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    _select(node)
    assert node.ids == list(range(1, 7))
    assert set(node.urls) == {URL}


def test_request_without_an_answer_is_tried_again() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    node.failures = [503] * (ATTEMPTS - 1)
    assert _entries(_select(node)) == [(1, B, 4), (2, A, 2)]
    assert node.methods()[:ATTEMPTS] == ["eth_chainId"] * ATTEMPTS
    assert node.ids == list(range(1, len(node.ids) + 1))


def test_request_that_never_gets_an_answer_fails_after_the_last_try() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    node.failures = [429] * ATTEMPTS
    with pytest.raises(EndpointFailedError) as raised:
        _select(node)
    assert str(raised.value) == "the endpoint answered eth_chainId with status 429"
    assert len(node.calls) == ATTEMPTS
    assert ATTEMPTS >= 2


def test_reply_that_cannot_be_used_is_not_asked_for_again() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    node.replace["eth_getBlockByNumber"] = None
    with pytest.raises(SelectionError, match="block 10 was not returned"):
        _select(node)
    assert node.methods() == ["eth_chainId", "eth_getBlockByNumber"]


@pytest.mark.parametrize(
    "body",
    [b"<html>", b"[]", b'{"id": 99, "result": "0x1"}', b'{"id": 1, "error": {}}', b'{"id": 1}'],
)
def test_reply_that_is_not_an_answer_is_not_asked_for_again(body: bytes) -> None:
    calls: list[bytes] = []

    def post(url: str, sent: bytes) -> Reply:
        calls.append(sent)
        return Reply(status=200, body=body)

    with pytest.raises(SelectionError) as raised:
        select_contracts(URL, last_block=30, blocks=3, step=10, count=2, post=post)
    assert not isinstance(raised.value, EndpointFailedError)
    assert len(calls) == 1


def test_no_error_repeats_the_endpoint_address_or_reply_text() -> None:
    for replaced in ("eth_chainId", "eth_getBlockByNumber", "eth_getCode"):
        node = Node(THREE_BLOCKS, ALL_CODE)
        node.replace[replaced] = MARKER
        with pytest.raises(SelectionError) as raised:
            _select(node)
        assert "SECRET" not in str(raised.value)
        assert "KEY123" not in str(raised.value)
        assert "\x1b" not in str(raised.value)


# --- One call -------------------------------------------------------------------------------------


def _answer(payload: object, status: int = 200) -> selection.Post:
    def post(url: str, body: bytes) -> Reply:
        return Reply(status=status, body=json.dumps(payload).encode())

    return post


def test_call_sends_a_json_rpc_request_and_returns_the_result() -> None:
    sent: list[tuple[str, Any]] = []

    def post(url: str, body: bytes) -> Reply:
        sent.append((url, json.loads(body)))
        return Reply(status=200, body=b'{"jsonrpc": "2.0", "id": 7, "result": {"a": [1]}}')

    assert rpc_call(URL, "eth_x", ["0x1", True], 7, post=post) == {"a": [1]}
    assert sent == [(URL, {"jsonrpc": "2.0", "id": 7, "method": "eth_x", "params": ["0x1", True]})]


def test_result_that_is_null_is_returned_as_none() -> None:
    assert rpc_call(URL, "eth_x", [], 1, post=_answer({"id": 1, "result": None})) is None


@pytest.mark.parametrize("status", [199, 201, 204, 301, 400, 404, 429, 500, 503])
def test_status_other_than_200_is_an_endpoint_failure(status: int) -> None:
    with pytest.raises(EndpointFailedError) as raised:
        rpc_call(URL, "eth_x", [], 1, post=_answer({"id": 1, "result": MARKER}, status))
    assert str(raised.value) == f"the endpoint answered eth_x with status {status}"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"", "is not JSON"),
        (b"<html>" + MARKER.encode(), "is not JSON"),
        (b"\xff\xfe", "is not JSON"),
        (b"[" * 100_000, "is not JSON"),
        (b"[]", "is not a JSON object"),
        (b'"' + b"SECRET" + b'"', "is not a JSON object"),
        (b"null", "is not a JSON object"),
        (b'{"result": 1}', "is for another request"),
        (b'{"id": 2, "result": 1}', "is for another request"),
        (b'{"id": "1", "result": 1}', "is for another request"),
        (b'{"id": true, "result": 1}', "is for another request"),
        (b'{"id": null, "result": 1}', "is for another request"),
        (b'{"id": 1, "error": {"code": -32000, "message": "SECRET"}}', "reported an error"),
        (b'{"id": 1, "error": "SECRET", "result": 1}', "reported an error"),
        (b'{"id": 1}', "holds no result"),
    ],
)
def test_reply_that_is_not_an_answer_to_the_request_is_refused(body: bytes, message: str) -> None:
    def post(url: str, sent: bytes) -> Reply:
        return Reply(status=200, body=body)

    with pytest.raises(SelectionError) as raised:
        rpc_call(URL, "eth_x", [], 1, post=post)
    assert not isinstance(raised.value, EndpointFailedError)
    assert str(raised.value) == f"the reply to eth_x {message}" or str(raised.value) == (
        "the endpoint reported an error for eth_x"
    )
    assert message in str(raised.value)
    assert "SECRET" not in str(raised.value)


def test_error_that_is_null_is_no_error() -> None:
    assert rpc_call(URL, "eth_x", [], 1, post=_answer({"id": 1, "error": None, "result": 5})) == 5


# --- One block ------------------------------------------------------------------------------------


def _block(number: object = "0xa", transactions: object = None) -> dict[str, object]:
    return {"number": number, "transactions": [] if transactions is None else transactions}


def test_block_gives_each_recipient_in_lowercase_and_skips_creations() -> None:
    block = _block(transactions=[{"to": "0x" + "AB" * 20}, {"to": None}, {}, {"to": A}])
    assert block_recipients(block, 10) == ["0x" + "ab" * 20, A]
    assert block_recipients(_block(), 10) == []


@pytest.mark.parametrize(
    ("result", "message"),
    [
        (None, "block 10 was not returned"),
        ([], "block 10 was not returned"),
        (MARKER, "block 10 was not returned"),
        (_block(number="0xb"), "the reply for block 10 is another block"),
        (_block(number="0x0a"), "a block number is not a hexadecimal number"),
        (_block(number="0xA"), "a block number is not a hexadecimal number"),
        (_block(number="10"), "a block number is not a hexadecimal number"),
        (_block(number=10), "a block number is not a hexadecimal number"),
        (_block(number="0x" + "f" * 17), "a block number is not a hexadecimal number"),
        (_block(number=None), "a block number is not a hexadecimal number"),
        ({"transactions": []}, "a block number is not a hexadecimal number"),
        ({"number": "0xa"}, "block 10 holds no usable list of transactions"),
        (_block(transactions={}), "block 10 holds no usable list of transactions"),
        (_block(transactions="0x"), "block 10 holds no usable list of transactions"),
        (_block(transactions=["0x" + "00" * 32]), "block 10 was returned without its transactions"),
        (_block(transactions=[None]), "block 10 was returned without its transactions"),
        (_block(transactions=[{"to": 5}]), "a transaction of block 10 is sent to no address"),
        (_block(transactions=[{"to": ""}]), "a transaction of block 10 is sent to no address"),
        (_block(transactions=[{"to": A[:-1]}]), "a transaction of block 10 is sent to no address"),
        (_block(transactions=[{"to": A + "0"}]), "a transaction of block 10 is sent to no address"),
        (_block(transactions=[{"to": A[2:]}]), "a transaction of block 10 is sent to no address"),
        (
            _block(transactions=[{"to": "0x" + "zz" * 20}]),
            "a transaction of block 10 is sent to no address",
        ),
        (_block(transactions=[{"to": MARKER}]), "a transaction of block 10 is sent to no address"),
        (
            _block(transactions=[{"to": A + "\n"}]),
            "a transaction of block 10 is sent to no address",
        ),
    ],
)
def test_block_that_cannot_be_used_is_refused(result: object, message: str) -> None:
    with pytest.raises(SelectionError) as raised:
        block_recipients(result, 10)
    assert str(raised.value) == message


def test_block_with_too_many_transactions_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selection, "MAX_BLOCK_TRANSACTIONS", 3)
    assert len(block_recipients(_block(transactions=[{"to": A}] * 3), 10)) == 3
    with pytest.raises(SelectionError, match="holds no usable list of transactions"):
        block_recipients(_block(transactions=[{"to": A}] * 4), 10)


# --- Code -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected"), [("0x", "0x"), ("0x60", "0x60"), ("0xEF01", "0xef01")]
)
def test_code_is_returned_in_lowercase(code: str, expected: str) -> None:
    assert check_code(code) == expected


@pytest.mark.parametrize(
    "code", [None, 0, b"0x", "", "0", "60", "0x6", "0x6g", "0x60\n", " 0x60", MARKER, ["0x"]]
)
def test_code_that_is_not_hexadecimal_text_is_refused(code: object) -> None:
    with pytest.raises(SelectionError) as raised:
        check_code(code)
    assert str(raised.value) == "the code of an address is not hexadecimal text"


def test_code_past_the_size_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selection, "MAX_CODE_CHARS", 6)
    assert check_code("0x6080") == "0x6080"
    with pytest.raises(SelectionError):
        check_code("0x608060")


# --- The endpoint address -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        URL,
        "https://node.example.org",
        "https://node.example.org:8545/",
        "https://[2001:db8::1]/rpc?key=abc",
        "https://" + "a" * (MAX_RPC_URL_CHARS - 8),
    ],
)
def test_https_address_with_a_host_is_accepted(url: str) -> None:
    assert check_rpc_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://node.example.org",
        "ws://node.example.org",
        "file:///etc/passwd",
        "node.example.org",
        "https://",
        "https:///rpc",
        "HTTPS//node.example.org",
        "https://user@node.example.org",
        "https://user:pass@node.example.org",
        "https://:pass@node.example.org",
        "https://node.example.org/a b",
        "https://node.example.org/\n",
        "https://node.example.org/\x1b[2K",
        " https://node.example.org",
        "https://[2001:db8::1/rpc",
        "https://" + "a" * (MAX_RPC_URL_CHARS - 7),
        None,
        5,
        b"https://node.example.org",
    ],
)
def test_address_that_is_not_a_plain_https_address_is_refused(url: Any) -> None:
    with pytest.raises(SelectionError) as raised:
        check_rpc_url(url)
    assert "endpoint address" in str(raised.value)
    if isinstance(url, str) and len(url) > len("https://"):
        assert url not in str(raised.value)


def test_selection_refuses_a_bad_address_before_any_request() -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    with pytest.raises(SelectionError, match="endpoint address"):
        select_contracts("http://node.example.org", last_block=30, post=node.post)
    assert node.calls == []


# --- The request itself, with the network replaced -----------------------------------------------


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self.asked_for: list[int] = []

    def read(self, amount: int) -> bytes:
        self.asked_for.append(amount)
        return self._body[:amount]

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _Opener:
    def __init__(self, outcome: _Response | BaseException) -> None:
        self.outcome = outcome
        self.requests: list[tuple[urllib.request.Request, float]] = []
        self.handlers: list[Any] = []

    def open(self, request: urllib.request.Request, timeout: float) -> _Response:
        self.requests.append((request, timeout))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _install(monkeypatch: pytest.MonkeyPatch, outcome: _Response | BaseException) -> _Opener:
    opener = _Opener(outcome)

    def build_opener(*given: Any) -> _Opener:
        opener.handlers.extend(given)
        return opener

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    return opener


def test_request_is_posted_with_a_timeout_a_size_limit_and_no_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    response = _Response(200, b'{"ok": true}')
    opener = _install(monkeypatch, response)
    assert http_post(URL, b'{"id": 1}') == Reply(status=200, body=b'{"ok": true}')
    ((request, timeout),) = opener.requests
    assert request.full_url == URL
    assert request.get_method() == "POST"
    assert request.data == b'{"id": 1}'
    assert timeout == RPC_TIMEOUT_SECONDS
    assert response.asked_for == [MAX_RPC_RESPONSE_BYTES + 1]
    assert opener.handlers == [sourcify._RefuseRedirect]
    assert dict(request.header_items()) == {
        "User-agent": "pqc-audit",
        "Accept": "application/json",
        "Content-type": "application/json",
    }


@pytest.mark.parametrize(
    "url", ["http://node.example.org", "file:///etc/passwd", "https://u:p@node.example.org", ""]
)
def test_post_to_an_address_that_is_not_plain_https_is_refused_before_it_is_sent(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    opener = _install(monkeypatch, AssertionError("no request should be made"))
    with pytest.raises(SelectionError, match="endpoint address"):
        http_post(url, b"{}")
    assert opener.requests == []


def test_error_status_is_returned_with_its_body(monkeypatch: pytest.MonkeyPatch) -> None:
    error = urllib.error.HTTPError(URL, 429, "Too Many", Message(), BytesIO(b"slow down"))
    _install(monkeypatch, error)
    assert http_post(URL, b"{}") == Reply(status=429, body=b"slow down")


@pytest.mark.parametrize(
    "failure",
    [
        urllib.error.URLError(f"cannot resolve {MARKER}"),
        TimeoutError(MARKER),
        ConnectionResetError(MARKER),
        OSError(MARKER),
        ValueError(MARKER),
    ],
)
def test_failed_request_is_reported_by_kind_only(
    failure: BaseException, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, failure)
    with pytest.raises(EndpointFailedError) as raised:
        http_post(URL, b"{}")
    assert str(raised.value) == f"the request to the endpoint failed: {type(failure).__name__}"


def test_reply_past_the_size_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selection, "MAX_RPC_RESPONSE_BYTES", 10)
    _install(monkeypatch, _Response(200, b"x" * 10))
    assert http_post(URL, b"{}").body == b"x" * 10
    _install(monkeypatch, _Response(200, b"x" * 11))
    with pytest.raises(EndpointFailedError, match="larger than 10 bytes"):
        http_post(URL, b"{}")


def test_limits_are_sensible() -> None:
    assert 1 <= RPC_TIMEOUT_SECONDS <= 120
    assert 1024 * 1024 <= MAX_RPC_RESPONSE_BYTES <= 64 * 1024 * 1024
    assert selection.MAX_BLOCK_TRANSACTIONS >= 10_000
    assert selection.MAX_CODE_CHARS >= 2 + 2 * 24_576
    assert MAX_COUNT >= 50
    assert MAX_BLOCKS >= 500


# --- The stored selection -------------------------------------------------------------------------


def _stored(**overrides: Any) -> dict[str, Any]:
    stored: dict[str, Any] = {
        "chain_id": 1,
        "first_block": 10,
        "last_block": 30,
        "step": 10,
        "blocks_sampled": 3,
        "transactions_counted": 9,
        "code_block": 30,
        "skipped_without_code": 1,
        "skipped_delegations": 2,
        "entries": [
            {"rank": 1, "address": B, "transactions": 4},
            {"rank": 2, "address": A, "transactions": 2},
            {"rank": 3, "address": C, "transactions": 2},
        ],
    }
    stored.update(overrides)
    return stored


def _entry(rank: int, address: str, transactions: int) -> dict[str, Any]:
    return {"rank": rank, "address": address, "transactions": transactions}


def test_selection_round_trips_through_json() -> None:
    chosen = Selection.model_validate(_stored())
    assert Selection.model_validate_json(chosen.model_dump_json()) == chosen
    assert json.loads(chosen.model_dump_json()) == _stored()


def test_selection_made_from_a_node_round_trips() -> None:
    chosen = _select(Node(THREE_BLOCKS, ALL_CODE), count=4)
    assert Selection.model_validate_json(chosen.model_dump_json(indent=2)) == chosen


def test_unknown_field_is_refused() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        Selection.model_validate(_stored(note="x"))
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        SelectionEntry.model_validate({**_entry(1, A, 1), "name": "x"})


@pytest.mark.parametrize(
    "field",
    [
        "chain_id",
        "first_block",
        "last_block",
        "step",
        "blocks_sampled",
        "transactions_counted",
        "code_block",
        "skipped_without_code",
        "skipped_delegations",
        "entries",
    ],
)
def test_every_field_is_required(field: str) -> None:
    stored = _stored()
    del stored[field]
    with pytest.raises(ValidationError, match="Field required"):
        Selection.model_validate(stored)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"chain_id": 0}, "greater than or equal to 1"),
        ({"chain_id": MAX_CHAIN_ID + 1}, "less than or equal to"),
        ({"first_block": -1}, "greater than or equal to 0"),
        ({"last_block": MAX_BLOCK_NUMBER + 1}, "less than or equal to"),
        ({"step": 0}, "greater than or equal to 1"),
        ({"step": MAX_STEP + 1}, "less than or equal to"),
        ({"blocks_sampled": 0}, "greater than or equal to 1"),
        ({"blocks_sampled": MAX_BLOCKS + 1}, "less than or equal to"),
        ({"transactions_counted": -1}, "greater than or equal to 0"),
        ({"code_block": -1}, "greater than or equal to 0"),
        ({"code_block": MAX_BLOCK_NUMBER + 1}, "less than or equal to"),
        ({"skipped_without_code": -1}, "greater than or equal to 0"),
        ({"skipped_delegations": -1}, "greater than or equal to 0"),
        ({"entries": []}, "at least 1 item"),
        ({"first_block": 11}, "first_block does not follow"),
        ({"blocks_sampled": 2}, "first_block does not follow"),
        ({"step": 9}, "first_block does not follow"),
        ({"code_block": 29}, "code_block must not be before last_block"),
        ({"transactions_counted": 7}, "more transactions than were counted"),
        ({"entries": [_entry(2, B, 4)]}, "ranks must run from 1"),
        ({"entries": [_entry(1, B, 4), _entry(3, A, 2)]}, "ranks must run from 1"),
        ({"entries": [_entry(1, B, 4), _entry(1, A, 2)]}, "ranks must run from 1"),
        ({"entries": [_entry(1, B, 4), _entry(2, B, 2)]}, "an address is listed twice"),
        ({"entries": [_entry(1, B, 2), _entry(2, A, 4)]}, "must not increase down the ranking"),
        ({"entries": [_entry(1, B, 2), _entry(2, A, 2)]}, "a tie must go to the lower address"),
    ],
)
def test_selection_that_breaks_a_rule_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Selection.model_validate(_stored(**overrides))


def test_selection_holds_no_more_entries_than_the_limit() -> None:
    entries = [_entry(rank, _address(rank), 1) for rank in range(1, MAX_COUNT + 1)]
    stored = _stored(entries=entries, transactions_counted=MAX_COUNT)
    assert len(Selection.model_validate(stored).entries) == MAX_COUNT
    extra = {"rank": MAX_COUNT, "address": _address(MAX_COUNT + 1), "transactions": 1}
    with pytest.raises(ValidationError, match="at most"):
        Selection.model_validate(_stored(entries=[*entries, extra], transactions_counted=10**6))


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (_entry(0, A, 1), "greater than or equal to 1"),
        (_entry(MAX_COUNT + 1, A, 1), "less than or equal to"),
        (_entry(1, A, 0), "greater than or equal to 1"),
        (_entry(1, A, -3), "greater than or equal to 1"),
        (_entry(1, "0x" + "AB" * 20, 1), "40 lowercase hexadecimal"),
        (_entry(1, A[:-1], 1), "40 lowercase hexadecimal"),
        (_entry(1, A[2:], 1), "40 lowercase hexadecimal"),
        (_entry(1, A + "\n", 1), "40 lowercase hexadecimal"),
        (_entry(1, "", 1), "40 lowercase hexadecimal"),
        ({"rank": 1, "address": None, "transactions": 1}, "valid string"),
        ({"rank": 1, "transactions": 1}, "Field required"),
        ({"address": A, "transactions": 1}, "Field required"),
        ({"rank": 1, "address": A}, "Field required"),
    ],
)
def test_entry_that_breaks_a_rule_is_refused(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        SelectionEntry.model_validate(entry)


# --- The command ----------------------------------------------------------------------------------


def _arguments(out: Path, *extra: str) -> list[str]:
    return [
        "--rpc-url",
        URL,
        "--last-block",
        "30",
        "--blocks",
        "3",
        "--step",
        "10",
        "--count",
        "2",
        "--pause-seconds",
        "0",
        "--out",
        str(out),
        *extra,
    ]


def test_command_writes_the_selection(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "selection.json"
    node = Node(THREE_BLOCKS, ALL_CODE)
    assert main(_arguments(out), post=node.post) == 0
    written = out.read_text(encoding="utf-8")
    assert written.endswith("}\n")
    assert Selection.model_validate_json(written) == _select(Node(THREE_BLOCKS, ALL_CODE))
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "3 of 3 blocks read" in captured.err
    assert "2 contracts written" in captured.err
    assert "KEY123" not in captured.err


def test_command_passes_the_code_block(tmp_path: Path) -> None:
    out = tmp_path / "selection.json"
    node = Node(THREE_BLOCKS, ALL_CODE)
    assert main(_arguments(out, "--code-block", "45"), post=node.post) == 0
    assert Selection.model_validate_json(out.read_text(encoding="utf-8")).code_block == 45


def test_command_that_fails_writes_nothing_and_says_why(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "selection.json"
    node = Node(THREE_BLOCKS, {A: CODE})
    assert main(_arguments(out), post=node.post) == 1
    assert not out.exists()
    captured = capsys.readouterr()
    assert "selection failed: only 1 of the 2 contracts asked for" in captured.err
    assert "KEY123" not in captured.err


def test_command_that_cannot_write_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    node = Node(THREE_BLOCKS, ALL_CODE)
    assert main(_arguments(tmp_path / "missing" / "selection.json"), post=node.post) == 1
    assert "selection not written: FileNotFoundError" in capsys.readouterr().err


def test_command_passes_the_pause(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "selection.json"
    node = Node(THREE_BLOCKS, ALL_CODE)
    arguments = [*_arguments(out), "--pause-seconds", "61"]
    assert main(arguments, post=node.post) == 1
    assert "selection failed: pause_seconds must be between 0 and 60" in capsys.readouterr().err
    assert node.calls == []


def test_command_defaults_are_the_pilot_rule() -> None:
    args = selection._parser().parse_args(["--rpc-url", URL, "--last-block", "1", "--out", "x"])
    assert (args.blocks, args.step, args.count, args.code_block) == (500, 100, 50, None)
    assert args.pause_seconds == 0.1


@pytest.mark.parametrize("missing", ["--rpc-url", "--last-block", "--out"])
def test_command_needs_its_required_arguments(missing: str, tmp_path: Path) -> None:
    arguments = _arguments(tmp_path / "selection.json")
    position = arguments.index(missing)
    del arguments[position : position + 2]
    with pytest.raises(SystemExit) as raised:
        main(arguments, post=Node(THREE_BLOCKS, ALL_CODE).post)
    assert raised.value.code == 2
