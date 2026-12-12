"""Fetch the verified source of a deployed contract from Sourcify.

Sourcify (https://sourcify.dev) publishes, for a contract address on a chain, the
sources its bytecode was compiled from, the compiler settings, and whether the
contract is a proxy and which implementations it points at.

Everything in a reply is untrusted. Whoever verified a contract chose its source
names and wrote its source text, and the reply crosses the network. So:

* A request goes to one HTTPS host. A redirect is not followed. There is a timeout,
  and no more than ``MAX_RESPONSE_BYTES`` are read.
* A reply must be a JSON object of the expected shape, for the address and chain
  that were asked for, holding a Solidity contract.
* The sources must pass ``scanner.source_set.check_untrusted_source_set``.
* Nothing from a reply is written to disk or used as a path.
* An error message never repeats text from a reply.

No model call is made here. Standard library and Pydantic only.
"""

from __future__ import annotations

import json
import re
import unicodedata
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http.client import HTTPMessage
from typing import IO, Literal

from pydantic import Field, ValidationError, field_validator, model_validator

from scanner.limits import MAX_REMAPPINGS, MAX_SOURCE_NAME_CHARS, ScanLimitError
from scanner.source_set import check_untrusted_source_set
from schemas.audit_schema import StrictAuditModel

SOURCIFY_HOST = "sourcify.dev"
SERVER_URL = f"https://{SOURCIFY_HOST}/server"
REQUEST_FIELDS = "sources,compilation,proxyResolution"
REQUEST_TIMEOUT_SECONDS = 30
USER_AGENT = "pqc-audit"

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
"""Most bytes read from one reply. The sources of one contract may hold 16,000,000 characters."""

MAX_IMPLEMENTATIONS = 32
"""Most implementation addresses kept for one proxy. A diamond proxy can name dozens."""

MAX_CHAIN_ID = 2**53 - 1
"""Largest chain id accepted: the largest whole number JSON keeps exactly."""

_ADDRESS = re.compile(r"0x[0-9a-f]{40}")
_ADDRESS_ANY_CASE = re.compile(r"0x[0-9a-fA-F]{40}")
_CONTRACT_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,255}")
_MATCH_KINDS = ("exact_match", "match")


class DeployedSourceError(Exception):
    """Raised when a contract's verified source cannot be fetched or used."""


class NotVerifiedError(DeployedSourceError):
    """Raised when Sourcify holds no verified source for the address."""


class RequestFailedError(DeployedSourceError):
    """Raised when a request did not get an answer about the contract.

    The request failed or timed out, the reply was too large, or the server
    answered with a status that says nothing about the contract.
    """


def check_address(address: str) -> str:
    """Return a contract address in lowercase, or raise ``DeployedSourceError``.

    An address is ``0x`` followed by 40 hexadecimal characters. A mixed-case
    checksum is accepted and not verified.
    """
    if not isinstance(address, str) or _ADDRESS_ANY_CASE.fullmatch(address) is None:
        raise DeployedSourceError("an address is 0x followed by 40 hexadecimal characters")
    return address.lower()


def check_chain_id(chain_id: int) -> int:
    """Return a chain id, or raise ``DeployedSourceError`` when it is not a positive number."""
    if isinstance(chain_id, bool) or not isinstance(chain_id, int):
        raise DeployedSourceError("a chain id is a whole number")
    if not 1 <= chain_id <= MAX_CHAIN_ID:
        raise DeployedSourceError(f"a chain id is between 1 and {MAX_CHAIN_ID}")
    return chain_id


class VerifiedContract(StrictAuditModel):
    """The verified source of one deployed contract.

    Attributes:
        chain_id: The chain the contract is deployed on.
        address: The contract's address, in lowercase.
        name: The name of the compiled contract.
        source_name: The name of the source that declares the contract.
        match: ``exact_match`` when the sources reproduce the deployed bytecode and
            its metadata hash, ``match`` when they reproduce the bytecode only.
        sources: Source name to source text.
        remappings: The compiler remappings, as written.
        implementations: For a proxy, the addresses Sourcify names as its
            implementations, in lowercase. Empty for any other contract.
    """

    chain_id: int = Field(..., ge=1, le=MAX_CHAIN_ID)
    address: str
    name: str
    source_name: str
    match: Literal["exact_match", "match"]
    sources: dict[str, str] = Field(..., min_length=1)
    remappings: list[str] = Field(default_factory=list, max_length=MAX_REMAPPINGS)
    implementations: list[str] = Field(default_factory=list, max_length=MAX_IMPLEMENTATIONS)

    @field_validator("address")
    @classmethod
    def _address_is_lowercase_hex(cls, value: str) -> str:
        if _ADDRESS.fullmatch(value) is None:
            raise ValueError("address must be 0x and 40 lowercase hexadecimal characters")
        return value

    @field_validator("name")
    @classmethod
    def _name_is_an_identifier(cls, value: str) -> str:
        if _CONTRACT_NAME.fullmatch(value) is None:
            raise ValueError("name must be a Solidity identifier")
        return value

    @field_validator("sources")
    @classmethod
    def _sources_are_within_the_limits(cls, value: dict[str, str]) -> dict[str, str]:
        try:
            check_untrusted_source_set(value)
        except ScanLimitError as exc:
            raise ValueError(str(exc)) from exc
        for text in value.values():
            try:
                text.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError("a source is not valid Unicode text") from exc
        return value

    @field_validator("remappings")
    @classmethod
    def _remappings_are_plain_text(cls, value: list[str]) -> list[str]:
        for item in value:
            if not _is_plain_text(item):
                raise ValueError("a remapping must be plain text within the name limit")
        return value

    @model_validator(mode="after")
    def _implementations_are_distinct_addresses(self) -> VerifiedContract:
        for item in self.implementations:
            if _ADDRESS.fullmatch(item) is None:
                raise ValueError("an implementation must be a lowercase address")
        if len(set(self.implementations)) != len(self.implementations):
            raise ValueError("an implementation is listed twice")
        if self.address in self.implementations:
            raise ValueError("a contract cannot be its own implementation")
        return self

    @model_validator(mode="after")
    def _source_name_is_a_solidity_source_of_the_set(self) -> VerifiedContract:
        if self.source_name not in self.sources or not self.source_name.endswith(".sol"):
            raise ValueError("source_name must name a Solidity source in sources")
        return self


def _is_plain_text(text: str) -> bool:
    """True for text within the name limit that holds no control or formatting character."""
    return len(text) <= MAX_SOURCE_NAME_CHARS and not any(
        unicodedata.category(character).startswith("C") for character in text
    )


@dataclass(frozen=True)
class Reply:
    """What one request returned: the status code and the body read so far."""

    status: int
    body: bytes


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """Turns a redirect into an error, so a request reaches no host but the one asked."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def contract_url(chain_id: int, address: str) -> str:
    """The address of one contract's record on the Sourcify server."""
    return (
        f"{SERVER_URL}/v2/contract/{check_chain_id(chain_id)}/{check_address(address)}"
        f"?fields={REQUEST_FIELDS}"
    )


def http_get(url: str) -> Reply:
    """Request ``url`` from the Sourcify server and return the status and body.

    Raises:
        RequestFailedError: The address is not on the Sourcify server, the request
            failed or timed out, or the body is longer than ``MAX_RESPONSE_BYTES``.
    """
    if not url.startswith(f"{SERVER_URL}/"):
        raise RequestFailedError("refusing a request that is not to the Sourcify server")
    opener = urllib.request.build_opener(_RefuseRedirect)
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            status = int(response.status)
            body: bytes = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        body = exc.read(MAX_RESPONSE_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise RequestFailedError(f"the request to Sourcify failed: {type(exc).__name__}") from exc
    if len(body) > MAX_RESPONSE_BYTES:
        raise RequestFailedError(f"the reply is larger than {MAX_RESPONSE_BYTES} bytes")
    return Reply(status=status, body=body)


def _object(value: object, what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise DeployedSourceError(f"the reply has no {what}")
    return value


def _sources(value: object) -> dict[str, str]:
    """Source name to text, from the ``sources`` object of a reply."""
    sources: dict[str, str] = {}
    for name, entry in _object(value, "sources").items():
        content = entry.get("content") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not isinstance(content, str):
            raise DeployedSourceError("a source in the reply has no text")
        sources[name] = content
    return sources


def _declaring_source(compilation: dict[str, object]) -> object:
    """The source name in ``fullyQualifiedName``, which is written ``source:Contract``."""
    qualified = compilation.get("fullyQualifiedName")
    name = compilation.get("name")
    if not isinstance(qualified, str) or not isinstance(name, str):
        return None
    source, colon, contract = qualified.rpartition(":")
    return source if colon and contract == name else None


def _remappings(compilation: dict[str, object]) -> list[str]:
    """The remappings in the compiler settings that are usable. The rest are dropped."""
    settings = compilation.get("compilerSettings")
    listed = settings.get("remappings") if isinstance(settings, dict) else None
    if not isinstance(listed, list):
        return []
    usable = [item for item in listed if isinstance(item, str) and _is_plain_text(item)]
    return usable[:MAX_REMAPPINGS]


def _implementations(resolution: object, own_address: str) -> list[str]:
    """The implementation addresses of a proxy, lowercase, each once, in the order given."""
    if not isinstance(resolution, dict) or resolution.get("isProxy") is not True:
        return []
    listed = resolution.get("implementations")
    if not isinstance(listed, list):
        return []
    addresses: list[str] = []
    for item in listed:
        address = item.get("address") if isinstance(item, dict) else None
        if not isinstance(address, str) or _ADDRESS_ANY_CASE.fullmatch(address) is None:
            raise DeployedSourceError("an implementation in the reply has no address")
        lowered = address.lower()
        if lowered != own_address and lowered not in addresses:
            addresses.append(lowered)
    if len(addresses) > MAX_IMPLEMENTATIONS:
        raise DeployedSourceError(
            f"the proxy names more than {MAX_IMPLEMENTATIONS} implementations"
        )
    return addresses


def parse_contract(body: bytes, chain_id: int, address: str) -> VerifiedContract:
    """Read a contract record from the body of a Sourcify reply.

    Raises:
        NotVerifiedError: The record says the contract is not verified.
        DeployedSourceError: The body is not the record that was asked for, is not a
            Solidity contract, or is past a limit.
    """
    wanted_chain = check_chain_id(chain_id)
    wanted_address = check_address(address)
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise DeployedSourceError("the reply is not JSON") from exc
    record = _object(payload, "contract record")
    match = record.get("match")
    if match is None:
        raise NotVerifiedError("the contract is not verified on Sourcify")
    if match not in _MATCH_KINDS:
        raise DeployedSourceError("the reply does not say how the contract was verified")
    if str(record.get("chainId")) != str(wanted_chain):
        raise DeployedSourceError("the reply is for another chain")
    replied_address = record.get("address")
    if not isinstance(replied_address, str) or replied_address.lower() != wanted_address:
        raise DeployedSourceError("the reply is for another address")
    compilation = _object(record.get("compilation"), "compilation record")
    if compilation.get("language") != "Solidity":
        raise DeployedSourceError("the contract is not written in Solidity")
    try:
        return VerifiedContract.model_validate(
            {
                "chain_id": wanted_chain,
                "address": wanted_address,
                "name": compilation.get("name"),
                "source_name": _declaring_source(compilation),
                "match": match,
                "sources": _sources(record.get("sources")),
                "remappings": _remappings(compilation),
                "implementations": _implementations(record.get("proxyResolution"), wanted_address),
            }
        )
    except ValidationError as exc:
        reasons = sorted(
            {str(error["msg"]).removeprefix("Value error, ") for error in exc.errors()}
        )
        fields = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
        safe = [reason for reason in reasons if _is_safe_reason(reason)]
        detail = "; ".join(safe) if safe else f"invalid {', '.join(fields)}"
        raise DeployedSourceError(f"the verified source cannot be used: {detail}") from exc


_SAFE_REASONS = re.compile(r"[A-Za-z0-9 ,.'()-]{1,200}")


def _is_safe_reason(reason: str) -> bool:
    """True for a validation message made only of plain words and numbers."""
    return _SAFE_REASONS.fullmatch(reason) is not None


def fetch_verified_contract(
    chain_id: int,
    address: str,
    *,
    get: Callable[[str], Reply] = http_get,
) -> VerifiedContract:
    """Fetch and check the verified source of the contract at ``address``.

    Args:
        chain_id: The chain the contract is on. Ethereum mainnet is 1.
        address: The contract's address.
        get: Performs the request. Tests pass a function that makes no network call.

    Raises:
        NotVerifiedError: Sourcify holds no verified source for the address.
        RequestFailedError: The request failed, or the server gave no answer about
            the contract.
        DeployedSourceError: The reply cannot be used.
    """
    reply = get(contract_url(chain_id, address))
    if reply.status == 404:
        raise NotVerifiedError("the contract is not verified on Sourcify")
    if reply.status != 200:
        raise RequestFailedError(f"Sourcify answered with status {int(reply.status)}")
    return parse_contract(reply.body, chain_id, address)
