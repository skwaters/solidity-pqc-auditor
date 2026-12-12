"""Choose the contracts for a survey from a sample of blocks.

A survey is only worth reading if its contracts were chosen by a rule fixed before
anything was scanned, and if anyone can rebuild the list. The rule here is:

1. Take ``blocks`` blocks of one chain: every ``step``-th block ending at
   ``last_block``.
2. For each address, count the transactions in those blocks whose ``to`` is that
   address. A contract creation has no ``to`` and is not counted. Calls made
   inside a transaction are not counted.
3. Rank the addresses by that count, highest first. A tie goes to the lower
   address.
4. Walk down the ranking and keep the first ``count`` addresses that have code at
   ``code_block`` and whose code is not an EIP-7702 delegation (an account that
   points at a contract's code and is still controlled by its key).

The rule favours contracts that are called directly, such as tokens, routers and
bridges. A contract mostly reached through other contracts is under-represented.

The data comes from a JSON-RPC endpoint the caller names. Everything in a reply is
untrusted: a request goes to one HTTPS address, a redirect is not followed, there
is a timeout, no more than ``MAX_RPC_RESPONSE_BYTES`` are read, each reply is
checked for its shape, and an error message never repeats text from a reply or
the endpoint's address, which may hold a key.

No model call is made here. Standard library and Pydantic only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import Field, field_validator, model_validator

from deployed.sourcify import MAX_CHAIN_ID, Reply, _RefuseRedirect
from schemas.audit_schema import StrictAuditModel

RPC_TIMEOUT_SECONDS = 60
USER_AGENT = "pqc-audit"

MAX_RPC_URL_CHARS = 2_048
MAX_RPC_RESPONSE_BYTES = 32 * 1024 * 1024
"""Most bytes read from one reply. A full block with its transactions is a few megabytes."""

MAX_BLOCKS = 5_000
"""Most blocks sampled in one selection."""

MAX_STEP = 1_000_000
"""Largest distance between two sampled blocks."""

MAX_COUNT = 500
"""Most contracts one selection keeps."""

MAX_BLOCK_NUMBER = 2**53 - 1
"""Largest block number accepted: the largest whole number JSON keeps exactly."""

MAX_BLOCK_TRANSACTIONS = 100_000
"""Most transactions accepted in one block."""

MAX_CODE_CHARS = 1_000_000
"""Most characters accepted in the code of one address, as hexadecimal text."""

LOOKUPS_PER_CONTRACT = 40
"""Addresses looked up per contract wanted, before the walk down the ranking stops."""

ATTEMPTS = 3
"""Times one request is tried when the endpoint gives no usable answer."""

DELEGATION_PREFIX = "0xef0100"
_DELEGATION_CHARS = len(DELEGATION_PREFIX) + 40

_ADDRESS = re.compile(r"0x[0-9a-f]{40}")
_ADDRESS_ANY_CASE = re.compile(r"0x[0-9a-fA-F]{40}")
_QUANTITY = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})")
_CODE = re.compile(r"0x(?:[0-9a-fA-F]{2})*")

Post = Callable[[str, bytes], Reply]


class SelectionError(Exception):
    """Raised when the contracts for a survey cannot be chosen."""


class EndpointFailedError(SelectionError):
    """Raised when a request got no answer. The same request may succeed later."""


class SelectionEntry(StrictAuditModel):
    """One chosen contract.

    Attributes:
        rank: Its place among the chosen contracts, from 1.
        address: Its address, in lowercase.
        transactions: How many transactions in the sampled blocks were sent to it.
    """

    rank: int = Field(..., ge=1, le=MAX_COUNT)
    address: str
    transactions: int = Field(..., ge=1)

    @field_validator("address")
    @classmethod
    def _address_is_lowercase_hex(cls, value: str) -> str:
        if _ADDRESS.fullmatch(value) is None:
            raise ValueError("address must be 0x and 40 lowercase hexadecimal characters")
        return value


class Selection(StrictAuditModel):
    """The contracts chosen for a survey, and what they were chosen from.

    Attributes:
        chain_id: The chain the blocks belong to.
        first_block: The first sampled block.
        last_block: The last sampled block.
        step: The distance between two sampled blocks.
        blocks_sampled: How many blocks were sampled.
        transactions_counted: How many transactions in them had a ``to`` address.
        code_block: The block at which each address's code was read.
        skipped_without_code: Ranked addresses passed over for having no code.
        skipped_delegations: Ranked addresses passed over for being a delegation.
        entries: The chosen contracts, highest count first.
    """

    chain_id: int = Field(..., ge=1, le=MAX_CHAIN_ID)
    first_block: int = Field(..., ge=0, le=MAX_BLOCK_NUMBER)
    last_block: int = Field(..., ge=0, le=MAX_BLOCK_NUMBER)
    step: int = Field(..., ge=1, le=MAX_STEP)
    blocks_sampled: int = Field(..., ge=1, le=MAX_BLOCKS)
    transactions_counted: int = Field(..., ge=0)
    code_block: int = Field(..., ge=0, le=MAX_BLOCK_NUMBER)
    skipped_without_code: int = Field(..., ge=0)
    skipped_delegations: int = Field(..., ge=0)
    entries: list[SelectionEntry] = Field(..., min_length=1, max_length=MAX_COUNT)

    @model_validator(mode="after")
    def _blocks_are_consistent(self) -> Selection:
        if self.first_block != self.last_block - (self.blocks_sampled - 1) * self.step:
            raise ValueError("first_block does not follow from last_block, step and blocks_sampled")
        if self.code_block < self.last_block:
            raise ValueError("code_block must not be before last_block")
        return self

    @model_validator(mode="after")
    def _entries_are_a_ranking(self) -> Selection:
        if [entry.rank for entry in self.entries] != list(range(1, len(self.entries) + 1)):
            raise ValueError("ranks must run from 1 without a gap")
        if len({entry.address for entry in self.entries}) != len(self.entries):
            raise ValueError("an address is listed twice")
        for higher, lower in zip(self.entries, self.entries[1:], strict=False):
            if lower.transactions > higher.transactions:
                raise ValueError("transactions must not increase down the ranking")
            if lower.transactions == higher.transactions and lower.address < higher.address:
                raise ValueError("a tie must go to the lower address")
        if sum(entry.transactions for entry in self.entries) > self.transactions_counted:
            raise ValueError("the entries hold more transactions than were counted")
        return self


def check_rpc_url(url: str) -> str:
    """Return an endpoint address, or raise ``SelectionError`` when it cannot be used.

    The address must be an ``https`` address with a host, no user name or
    password, and no space or control character.
    """
    if not isinstance(url, str) or not 1 <= len(url) <= MAX_RPC_URL_CHARS:
        raise SelectionError(f"an endpoint address has 1 to {MAX_RPC_URL_CHARS} characters")
    if any(character.isspace() or not character.isprintable() for character in url):
        raise SelectionError("an endpoint address holds no space or control character")
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError as exc:
        raise SelectionError("the endpoint address cannot be read") from exc
    if parts.scheme != "https" or not host:
        raise SelectionError("an endpoint address starts with https:// and names a host")
    if "@" in parts.netloc:
        raise SelectionError("an endpoint address must not hold a user name or password")
    return url


def http_post(url: str, body: bytes) -> Reply:
    """Send ``body`` as JSON to the endpoint at ``url`` and return the status and body.

    Raises:
        SelectionError: ``url`` is not an address this module will send to.
        EndpointFailedError: The request failed or timed out, or the body is
            longer than ``MAX_RPC_RESPONSE_BYTES``.
    """
    opener = urllib.request.build_opener(_RefuseRedirect)
    request = urllib.request.Request(
        check_rpc_url(url),
        data=body,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    try:
        with opener.open(request, timeout=RPC_TIMEOUT_SECONDS) as response:
            status = int(response.status)
            reply: bytes = response.read(MAX_RPC_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        reply = exc.read(MAX_RPC_RESPONSE_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise EndpointFailedError(
            f"the request to the endpoint failed: {type(exc).__name__}"
        ) from exc
    if len(reply) > MAX_RPC_RESPONSE_BYTES:
        raise EndpointFailedError(f"the reply is larger than {MAX_RPC_RESPONSE_BYTES} bytes")
    return Reply(status=status, body=reply)


def rpc_call(
    url: str, method: str, params: Sequence[object], request_id: int, *, post: Post = http_post
) -> object:
    """Make one JSON-RPC call and return its result.

    Raises:
        EndpointFailedError: The endpoint answered with a status other than 200.
        SelectionError: The reply is not a JSON-RPC answer to this request, or
            the endpoint reported an error.
    """
    request = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": list(params)}
    reply = post(url, json.dumps(request).encode("ascii"))
    if reply.status != 200:
        raise EndpointFailedError(f"the endpoint answered {method} with status {int(reply.status)}")
    try:
        payload = json.loads(reply.body)
    except (ValueError, RecursionError) as exc:
        raise SelectionError(f"the reply to {method} is not JSON") from exc
    if not isinstance(payload, dict):
        raise SelectionError(f"the reply to {method} is not a JSON object")
    answered = payload.get("id")
    if isinstance(answered, bool) or answered != request_id:
        raise SelectionError(f"the reply to {method} is for another request")
    if payload.get("error") is not None:
        raise SelectionError(f"the endpoint reported an error for {method}")
    if "result" not in payload:
        raise SelectionError(f"the reply to {method} holds no result")
    return payload["result"]


def _quantity(value: object, what: str) -> int:
    """Read a JSON-RPC quantity: ``0x`` and hexadecimal digits without a leading zero."""
    if not isinstance(value, str) or _QUANTITY.fullmatch(value) is None:
        raise SelectionError(f"{what} is not a hexadecimal number")
    return int(value, 16)


def block_recipients(result: object, number: int) -> list[str]:
    """The ``to`` address, in lowercase, of each transaction of one block.

    Args:
        result: The result of ``eth_getBlockByNumber`` with full transactions.
        number: The block number that was asked for.

    Raises:
        SelectionError: The result is not that block, or a transaction's ``to`` is
            neither missing nor an address.
    """
    if not isinstance(result, dict):
        raise SelectionError(f"block {number} was not returned")
    if _quantity(result.get("number"), "a block number") != number:
        raise SelectionError(f"the reply for block {number} is another block")
    transactions = result.get("transactions")
    if not isinstance(transactions, list) or len(transactions) > MAX_BLOCK_TRANSACTIONS:
        raise SelectionError(f"block {number} holds no usable list of transactions")
    recipients: list[str] = []
    for transaction in transactions:
        if not isinstance(transaction, dict):
            raise SelectionError(f"block {number} was returned without its transactions")
        to = transaction.get("to")
        if to is None:
            continue
        if not isinstance(to, str) or _ADDRESS_ANY_CASE.fullmatch(to) is None:
            raise SelectionError(f"a transaction of block {number} is sent to no address")
        recipients.append(to.lower())
    return recipients


def check_code(result: object) -> str:
    """Return the code of an address as lowercase hexadecimal text, or raise ``SelectionError``."""
    if (
        not isinstance(result, str)
        or len(result) > MAX_CODE_CHARS
        or _CODE.fullmatch(result) is None
    ):
        raise SelectionError("the code of an address is not hexadecimal text")
    return result.lower()


def is_delegation(code: str) -> bool:
    """True for the code of an EIP-7702 delegation: ``0xef0100`` and a 20-byte address."""
    return len(code) == _DELEGATION_CHARS and code.lower().startswith(DELEGATION_PREFIX)


def sampled_blocks(last_block: int, blocks: int, step: int) -> list[int]:
    """The sampled block numbers, lowest first.

    Raises:
        SelectionError: A number is outside its limits, or the sample would start
            before block 0.
    """
    for value, low, high, what in (
        (last_block, 0, MAX_BLOCK_NUMBER, "last_block"),
        (blocks, 1, MAX_BLOCKS, "blocks"),
        (step, 1, MAX_STEP, "step"),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise SelectionError(f"{what} must be a whole number between {low} and {high}")
    first_block = last_block - (blocks - 1) * step
    if first_block < 0:
        raise SelectionError("the sample would start before block 0")
    return list(range(first_block, last_block + 1, step))


def rank_recipients(counts: Counter[str]) -> list[tuple[str, int]]:
    """Addresses with their counts, highest count first, a tie to the lower address."""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def select_contracts(
    rpc_url: str,
    *,
    last_block: int,
    blocks: int = 500,
    step: int = 100,
    count: int = 50,
    code_block: int | None = None,
    post: Post = http_post,
    pause_seconds: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] | None = None,
) -> Selection:
    """Choose ``count`` contracts by the rule in this module's description.

    Args:
        rpc_url: The JSON-RPC endpoint to ask.
        last_block: The last sampled block.
        blocks: How many blocks to sample.
        step: The distance between two sampled blocks.
        count: How many contracts to keep.
        code_block: The block at which code is read. ``last_block`` when omitted.
            An endpoint that keeps only recent state needs a recent block here.
        post: Performs each request. Tests pass a function that makes no network call.
        pause_seconds: Time to wait between two requests.
        sleep: Waits. Tests pass a function that does not.
        progress: Told, in a few words, how far the sampling has got.

    Raises:
        EndpointFailedError: A request got no answer after ``ATTEMPTS`` tries.
        SelectionError: An argument is outside its limits, a reply cannot be used,
            or the sample holds fewer than ``count`` contracts.
    """
    url = check_rpc_url(rpc_url)
    numbers = sampled_blocks(last_block, blocks, step)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_COUNT:
        raise SelectionError(f"count must be a whole number between 1 and {MAX_COUNT}")
    read_at = last_block if code_block is None else code_block
    if isinstance(read_at, bool) or not isinstance(read_at, int):
        raise SelectionError("code_block must be a whole number")
    if not last_block <= read_at <= MAX_BLOCK_NUMBER:
        raise SelectionError("code_block must not be before last_block")
    if isinstance(pause_seconds, bool) or not 0 <= pause_seconds <= 60:
        raise SelectionError("pause_seconds must be between 0 and 60")

    request_id = 0

    def ask(method: str, params: Sequence[object]) -> object:
        nonlocal request_id
        failure = EndpointFailedError("the endpoint was not asked")
        for _attempt in range(ATTEMPTS):
            request_id += 1
            if request_id > 1 and pause_seconds:
                sleep(pause_seconds)
            try:
                return rpc_call(url, method, params, request_id, post=post)
            except EndpointFailedError as exc:
                failure = exc
        raise failure

    chain_id = _quantity(ask("eth_chainId", []), "the chain id")
    if not 1 <= chain_id <= MAX_CHAIN_ID:
        raise SelectionError("the chain id is outside its limits")

    counts: Counter[str] = Counter()
    for position, number in enumerate(numbers, start=1):
        counts.update(block_recipients(ask("eth_getBlockByNumber", [hex(number), True]), number))
        if progress is not None and (position % 50 == 0 or position == len(numbers)):
            progress(f"{position} of {len(numbers)} blocks read")

    entries: list[SelectionEntry] = []
    without_code = 0
    delegations = 0
    for address, transactions in rank_recipients(counts)[: count * LOOKUPS_PER_CONTRACT]:
        code = check_code(ask("eth_getCode", [address, hex(read_at)]))
        if code == "0x":
            without_code += 1
        elif is_delegation(code):
            delegations += 1
        else:
            entries.append(
                SelectionEntry(rank=len(entries) + 1, address=address, transactions=transactions)
            )
            if len(entries) == count:
                break
    if len(entries) < count:
        raise SelectionError(
            f"only {len(entries)} of the {count} contracts asked for were found in the sample"
        )
    return Selection(
        chain_id=chain_id,
        first_block=numbers[0],
        last_block=last_block,
        step=step,
        blocks_sampled=len(numbers),
        transactions_counted=sum(counts.values()),
        code_block=read_at,
        skipped_without_code=without_code,
        skipped_delegations=delegations,
        entries=entries,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m deployed.selection",
        description=(
            "Choose the contracts for a survey: the addresses with code that were sent "
            "the most transactions in a sample of blocks. Asks a JSON-RPC endpoint."
        ),
    )
    parser.add_argument("--rpc-url", required=True, help="HTTPS address of a JSON-RPC endpoint")
    parser.add_argument("--last-block", required=True, type=int, help="Last sampled block")
    parser.add_argument("--blocks", type=int, default=500, help="Blocks to sample (default: 500)")
    parser.add_argument(
        "--step", type=int, default=100, help="Distance between sampled blocks (default: 100)"
    )
    parser.add_argument("--count", type=int, default=50, help="Contracts to keep (default: 50)")
    parser.add_argument(
        "--code-block",
        type=int,
        default=None,
        help="Block at which code is read (default: the last sampled block)",
    )
    parser.add_argument(
        "--pause-seconds",
        type=float,
        default=0.1,
        help="Wait between two requests (default: 0.1)",
    )
    parser.add_argument("--out", required=True, help="File to write the selection to")
    return parser


def main(argv: Sequence[str] | None = None, *, post: Post = http_post) -> int:
    """Run the selection from the command line. Returns the exit code.

    Args:
        argv: The arguments. The process's own when omitted.
        post: Performs each request. Tests pass a function that makes no network call.
    """
    args = _parser().parse_args(argv)
    try:
        selection = select_contracts(
            args.rpc_url,
            last_block=args.last_block,
            blocks=args.blocks,
            step=args.step,
            count=args.count,
            code_block=args.code_block,
            post=post,
            pause_seconds=args.pause_seconds,
            progress=lambda text: print(text, file=sys.stderr),
        )
    except SelectionError as exc:
        print(f"selection failed: {exc}", file=sys.stderr)
        return 1
    try:
        Path(args.out).write_text(selection.model_dump_json(indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"selection not written: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(f"{len(selection.entries)} contracts written to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
