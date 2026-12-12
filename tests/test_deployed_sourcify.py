"""Fetching a deployed contract's verified source (issue #139). No test makes a network call."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from deployed import sourcify
from deployed.sourcify import (
    MAX_CHAIN_ID,
    MAX_IMPLEMENTATIONS,
    MAX_RESPONSE_BYTES,
    REQUEST_TIMEOUT_SECONDS,
    SERVER_URL,
    DeployedSourceError,
    NotVerifiedError,
    Reply,
    RequestFailedError,
    VerifiedContract,
    check_address,
    check_chain_id,
    contract_url,
    fetch_verified_contract,
    http_get,
    parse_contract,
)
from scanner.limits import (
    MAX_REMAPPINGS,
    MAX_SOURCE_CHARS,
    MAX_SOURCE_NAME_CHARS,
    MAX_SOURCE_SET_FILES,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ADDRESS = "0x" + "ab" * 20
CHECKSUMMED = "0x" + "aB" * 20
OTHER = "0x" + "cd" * 20
THIRD = "0x" + "ef" * 20
# Planted in replies that must be refused; no error may repeat it.
MARKER = "SECRET\x1b[2K"

TOKEN = "contract Token {\n    function f(bytes32 h) external pure { ecrecover(h, 0, 0, 0); }\n}\n"


def _record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "match": "exact_match",
        "creationMatch": "exact_match",
        "runtimeMatch": "exact_match",
        "chainId": "1",
        "address": CHECKSUMMED,
        "sources": {"src/Token.sol": {"content": TOKEN}},
        "compilation": {
            "language": "Solidity",
            "compiler": "solc",
            "name": "Token",
            "fullyQualifiedName": "src/Token.sol:Token",
            "compilerSettings": {"remappings": [":pkg/=lib/pkg/"]},
        },
        "proxyResolution": {"isProxy": False, "proxyType": None, "implementations": []},
    }
    record.update(overrides)
    return record


def _compilation(**overrides: Any) -> dict[str, Any]:
    compilation = dict(_record()["compilation"])
    compilation.update(overrides)
    return compilation


def _body(**overrides: Any) -> bytes:
    return json.dumps(_record(**overrides)).encode("utf-8")


def _payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "chain_id": 1,
        "address": ADDRESS,
        "name": "Token",
        "source_name": "src/Token.sol",
        "match": "exact_match",
        "sources": {"src/Token.sol": TOKEN},
        "remappings": ["pkg/=lib/pkg/"],
        "implementations": [OTHER],
    }
    payload.update(overrides)
    return payload


# --- Addresses and chain ids ---------------------------------------------------------------------


@pytest.mark.parametrize("address", [ADDRESS, CHECKSUMMED, ADDRESS.upper().replace("0X", "0x")])
def test_address_is_returned_in_lowercase(address: str) -> None:
    assert check_address(address) == ADDRESS


@pytest.mark.parametrize(
    "address",
    [
        "",
        "0x",
        "0x1234",
        "ab" * 20,
        "0x" + "ab" * 19,
        "0x" + "ab" * 21,
        "0x" + "ab" * 19 + "zz",
        "0X" + "ab" * 20,
        " " + ADDRESS,
        ADDRESS + "\n",
        ADDRESS + "/../x",
        ADDRESS + "?fields=all",
        "0x" + "ａｂ" * 20,
        None,
        0xAB,
        ADDRESS.encode(),
    ],
)
def test_text_that_is_not_an_address_is_refused(address: Any) -> None:
    with pytest.raises(DeployedSourceError, match="0x followed by 40 hexadecimal"):
        check_address(address)


@pytest.mark.parametrize("chain_id", [1, 10, 8453, 42161, MAX_CHAIN_ID])
def test_chain_id_is_accepted(chain_id: int) -> None:
    assert check_chain_id(chain_id) == chain_id


@pytest.mark.parametrize("chain_id", [0, -1, MAX_CHAIN_ID + 1, True, False, 1.0, "1", None])
def test_chain_id_that_is_not_a_positive_whole_number_is_refused(chain_id: Any) -> None:
    with pytest.raises(DeployedSourceError, match="chain id"):
        check_chain_id(chain_id)


def test_record_address_names_the_one_host_and_the_checked_parts() -> None:
    assert contract_url(1, CHECKSUMMED) == (
        f"https://sourcify.dev/server/v2/contract/1/{ADDRESS}"
        "?fields=sources,compilation,proxyResolution"
    )
    assert contract_url(8453, ADDRESS).startswith(f"{SERVER_URL}/v2/contract/8453/0x")
    with pytest.raises(DeployedSourceError):
        contract_url(1, ADDRESS + "/../../x")
    with pytest.raises(DeployedSourceError):
        contract_url(0, ADDRESS)


# --- Reading a reply -----------------------------------------------------------------------------


def test_reply_is_read_into_a_contract() -> None:
    contract = parse_contract(_body(), 1, CHECKSUMMED)
    assert contract == VerifiedContract(
        chain_id=1,
        address=ADDRESS,
        name="Token",
        source_name="src/Token.sol",
        match="exact_match",
        sources={"src/Token.sol": TOKEN},
        remappings=[":pkg/=lib/pkg/"],
        implementations=[],
    )


def test_partial_match_is_kept_as_such() -> None:
    assert parse_contract(_body(match="match"), 1, ADDRESS).match == "match"


def test_fields_the_tool_does_not_use_are_ignored() -> None:
    body = _body(abi=[{"name": MARKER}], deployment={"deployer": MARKER}, verifiedAt=MARKER)
    assert parse_contract(body, 1, ADDRESS).name == "Token"


def test_proxy_implementations_are_lowercase_distinct_and_exclude_the_proxy() -> None:
    resolution = {
        "isProxy": True,
        "proxyType": "EIP1967Proxy",
        "implementations": [
            {"address": OTHER.upper().replace("0X", "0x"), "name": "V2"},
            {"address": OTHER, "name": "again"},
            {"address": CHECKSUMMED},
            {"address": THIRD, "name": MARKER},
        ],
    }
    contract = parse_contract(_body(proxyResolution=resolution), 1, ADDRESS)
    assert contract.implementations == [OTHER, THIRD]


@pytest.mark.parametrize(
    "resolution",
    [
        None,
        "proxy",
        [],
        {},
        {"isProxy": False, "implementations": [{"address": OTHER}]},
        {"isProxy": "true", "implementations": [{"address": OTHER}]},
        {"isProxy": 1, "implementations": [{"address": OTHER}]},
        {"isProxy": True},
        {"isProxy": True, "implementations": None},
        {"isProxy": True, "implementations": {"address": OTHER}},
    ],
)
def test_reply_that_names_no_proxy_has_no_implementations(resolution: Any) -> None:
    assert parse_contract(_body(proxyResolution=resolution), 1, ADDRESS).implementations == []


def test_reply_without_a_proxy_record_has_no_implementations() -> None:
    record = _record()
    del record["proxyResolution"]
    assert parse_contract(json.dumps(record).encode(), 1, ADDRESS).implementations == []


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ({"remappings": ["a/=b/", "c/=d/"]}, ["a/=b/", "c/=d/"]),
        ({"remappings": []}, []),
        ({}, []),
        (None, []),
        ("remappings", []),
        ({"remappings": "a/=b/"}, []),
        ({"remappings": {"a/": "b/"}}, []),
        ({"remappings": ["a/=b/", 5, None, ["x"], "c/=d/"]}, ["a/=b/", "c/=d/"]),
        ({"remappings": ["a/=b/", "bad\x1b/=x/", "bad\u202e/=x/"]}, ["a/=b/"]),
        ({"remappings": ["a/=" + "b" * MAX_SOURCE_NAME_CHARS]}, []),
    ],
)
def test_usable_remappings_are_kept_and_the_rest_dropped(
    settings: Any, expected: list[str]
) -> None:
    body = _body(compilation=_compilation(compilerSettings=settings))
    assert parse_contract(body, 1, ADDRESS).remappings == expected


def test_remappings_past_the_limit_are_dropped() -> None:
    listed = [f"p{index}/=t{index}/" for index in range(MAX_REMAPPINGS + 10)]
    body = _body(compilation=_compilation(compilerSettings={"remappings": listed}))
    assert parse_contract(body, 1, ADDRESS).remappings == listed[:MAX_REMAPPINGS]


@pytest.mark.parametrize(
    "qualified",
    ["src/Token.sol:Token", "https://example.org/a:b/Token.sol:Token", "C:\\code\\Token.sol:Token"],
)
def test_declaring_source_is_everything_before_the_last_colon(qualified: str) -> None:
    source = qualified.rpartition(":")[0]
    body = _body(
        sources={source: {"content": TOKEN}},
        compilation=_compilation(fullyQualifiedName=qualified),
    )
    assert parse_contract(body, 1, ADDRESS).source_name == source


@pytest.mark.parametrize("match", [None])
def test_unverified_record_is_reported_as_not_verified(match: Any) -> None:
    body = json.dumps({"match": match, "chainId": "1", "address": CHECKSUMMED}).encode()
    with pytest.raises(NotVerifiedError, match="not verified on Sourcify"):
        parse_contract(body, 1, ADDRESS)


MALFORMED: dict[str, bytes] = {
    "not-json": b"<html>" + MARKER.encode() + b"</html>",
    "empty": b"",
    "not-utf8": b"\xff\xfe{}",
    "json-array": json.dumps([_record()]).encode(),
    "json-text": json.dumps(MARKER).encode(),
    "deeply-nested": b"[" * 100_000 + b"]" * 100_000,
    "match-is-unknown": _body(match=MARKER),
    "match-is-a-number": _body(match=1),
    "another-chain": _body(chainId="5"),
    "chain-is-missing": _body(chainId=None),
    "another-address": _body(address=OTHER),
    "address-is-missing": _body(address=None),
    "address-is-not-text": _body(address=[CHECKSUMMED]),
    "no-compilation": _body(compilation=None),
    "compilation-is-text": _body(compilation=MARKER),
    "vyper": _body(compilation=_compilation(language="Vyper")),
    "language-is-unknown": _body(compilation=_compilation(language=MARKER)),
    "language-is-missing": _body(compilation=_compilation(language=None)),
    "name-is-missing": _body(compilation=_compilation(name=None, fullyQualifiedName=None)),
    "name-is-not-an-identifier": _body(
        compilation=_compilation(name=MARKER, fullyQualifiedName=f"src/Token.sol:{MARKER}")
    ),
    "name-has-a-space": _body(
        compilation=_compilation(name="To ken", fullyQualifiedName="src/Token.sol:To ken")
    ),
    "name-is-too-long": _body(
        compilation=_compilation(name="T" * 300, fullyQualifiedName="src/Token.sol:" + "T" * 300)
    ),
    "qualified-name-is-missing": _body(compilation=_compilation(fullyQualifiedName=None)),
    "qualified-name-has-no-colon": _body(compilation=_compilation(fullyQualifiedName="Token")),
    "qualified-name-is-another-contract": _body(
        compilation=_compilation(fullyQualifiedName="src/Token.sol:Other")
    ),
    "declaring-source-is-not-in-the-set": _body(
        compilation=_compilation(fullyQualifiedName=f"src/{MARKER}.sol:Token")
    ),
    "declaring-source-is-not-solidity": _body(
        sources={"src/Token.vy": {"content": TOKEN}, "A.sol": {"content": ""}},
        compilation=_compilation(fullyQualifiedName="src/Token.vy:Token"),
    ),
    "no-sources": _body(sources=None),
    "sources-is-a-list": _body(sources=[{"content": TOKEN}]),
    "sources-is-empty": _body(sources={}),
    "source-has-no-text": _body(sources={"src/Token.sol": {}}),
    "source-is-text-not-an-object": _body(sources={"src/Token.sol": TOKEN}),
    "source-text-is-a-number": _body(sources={"src/Token.sol": {"content": 5}}),
    "source-text-is-null": _body(sources={"src/Token.sol": {"content": None}}),
    "source-name-has-an-escape": _body(
        sources={"src/Token.sol": {"content": TOKEN}, f"{MARKER}.sol": {"content": TOKEN}}
    ),
    "source-name-is-empty": _body(
        sources={"src/Token.sol": {"content": TOKEN}, "": {"content": ""}}
    ),
    "source-name-is-too-long": _body(
        sources={
            "src/Token.sol": {"content": TOKEN},
            "s" * (MAX_SOURCE_NAME_CHARS + 1): {"content": ""},
        }
    ),
    "source-is-too-long": _body(
        sources={"src/Token.sol": {"content": "x" * (MAX_SOURCE_CHARS + 1)}}
    ),
    "too-many-sources": _body(
        sources={
            "src/Token.sol": {"content": TOKEN},
            **{f"{index}.sol": {"content": ""} for index in range(MAX_SOURCE_SET_FILES)},
        }
    ),
    "source-text-has-an-unpaired-surrogate": (
        _body().replace(b"contract Token", b"contract \\ud800Token")
    ),
    "implementation-has-no-address": _body(
        proxyResolution={"isProxy": True, "implementations": [{"name": MARKER}]}
    ),
    "implementation-is-text": _body(proxyResolution={"isProxy": True, "implementations": [OTHER]}),
    "implementation-address-is-malformed": _body(
        proxyResolution={"isProxy": True, "implementations": [{"address": MARKER}]}
    ),
    "too-many-implementations": _body(
        proxyResolution={
            "isProxy": True,
            "implementations": [
                {"address": f"0x{index:040x}"} for index in range(1, MAX_IMPLEMENTATIONS + 2)
            ],
        }
    ),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_malformed_reply_is_refused_without_repeating_it(case: str) -> None:
    with pytest.raises(DeployedSourceError) as raised:
        parse_contract(MALFORMED[case], 1, ADDRESS)
    assert not isinstance(raised.value, NotVerifiedError | RequestFailedError)
    message = str(raised.value)
    assert "SECRET" not in message
    assert "\x1b" not in message
    assert message.isprintable()
    assert len(message) < 300


def test_as_many_implementations_as_the_limit_are_kept() -> None:
    listed = [{"address": f"0x{index:040x}"} for index in range(1, MAX_IMPLEMENTATIONS + 1)]
    body = _body(proxyResolution={"isProxy": True, "implementations": listed})
    assert len(parse_contract(body, 1, ADDRESS).implementations) == MAX_IMPLEMENTATIONS


def test_more_implementations_than_the_limit_are_refused_by_name() -> None:
    listed = [{"address": f"0x{index:040x}"} for index in range(1, MAX_IMPLEMENTATIONS + 2)]
    body = _body(proxyResolution={"isProxy": True, "implementations": listed})
    with pytest.raises(DeployedSourceError, match="names more than 32 implementations"):
        parse_contract(body, 1, ADDRESS)


@pytest.mark.parametrize("match", ["perfect", "partial", "", 1, True, ["exact_match"], {}])
def test_unknown_kind_of_match_is_refused_by_name(match: Any) -> None:
    with pytest.raises(DeployedSourceError, match="does not say how the contract was verified"):
        parse_contract(_body(match=match), 1, ADDRESS)


def test_reply_is_checked_against_the_address_and_chain_asked_for() -> None:
    assert parse_contract(_body(chainId="8453"), 8453, ADDRESS).chain_id == 8453
    assert parse_contract(_body(chainId=8453), 8453, ADDRESS).chain_id == 8453
    with pytest.raises(DeployedSourceError, match="another chain"):
        parse_contract(_body(), 8453, ADDRESS)
    with pytest.raises(DeployedSourceError, match="another address"):
        parse_contract(_body(), 1, OTHER)
    with pytest.raises(DeployedSourceError, match="0x followed by"):
        parse_contract(_body(), 1, "0x12")


# --- The contract model --------------------------------------------------------------------------


def test_contract_model_accepts_a_complete_record_and_round_trips() -> None:
    contract = VerifiedContract.model_validate(_payload())
    assert contract.implementations == [OTHER]
    assert VerifiedContract.model_validate_json(contract.model_dump_json()) == contract


def test_contract_model_defaults_remappings_and_implementations_to_none() -> None:
    payload = _payload()
    del payload["remappings"]
    del payload["implementations"]
    contract = VerifiedContract.model_validate(payload)
    assert contract.remappings == []
    assert contract.implementations == []
    assert VerifiedContract.model_validate_json(contract.model_dump_json()) == contract


@pytest.mark.parametrize(
    "field_name", ["chain_id", "address", "name", "source_name", "match", "sources"]
)
def test_contract_model_requires_each_field(field_name: str) -> None:
    payload = _payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        VerifiedContract.model_validate(payload)


def test_contract_model_forbids_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        VerifiedContract.model_validate(_payload(abi=[]))


@pytest.mark.parametrize(
    "overrides",
    [
        {"chain_id": 0},
        {"chain_id": -1},
        {"chain_id": MAX_CHAIN_ID + 1},
        {"chain_id": None},
        {"address": CHECKSUMMED},
        {"address": "0x12"},
        {"address": ""},
        {"address": None},
        {"name": ""},
        {"name": "1Token"},
        {"name": "To-ken"},
        {"name": "Token\n"},
        {"name": "T" * 257},
        {"name": None},
        {"source_name": ""},
        {"source_name": "src/Other.sol"},
        {"source_name": None},
        {"match": "partial"},
        {"match": ""},
        {"match": None},
        {"sources": {}},
        {"sources": None},
        {"sources": {"src/Token.sol": None}},
        {"sources": {"src/Token.sol": TOKEN, "bad\x00.sol": ""}},
        {"sources": {"src/Token.sol": "x" * (MAX_SOURCE_CHARS + 1)}},
        {"sources": {"src/Token.sol": "contract \ud800 {}"}},
        {"sources": {"src/Token.vy": TOKEN}, "source_name": "src/Token.vy"},
        {"remappings": None},
        {"remappings": [5]},
        {"remappings": ["bad\x1b/=x/"]},
        {"remappings": ["a/=b/"] * (MAX_REMAPPINGS + 1)},
        {"implementations": None},
        {"implementations": [CHECKSUMMED.replace("aB", "cD")]},
        {"implementations": ["0x12"]},
        {"implementations": [OTHER, OTHER]},
        {"implementations": [ADDRESS]},
        {"implementations": [f"0x{index:040x}" for index in range(1, MAX_IMPLEMENTATIONS + 2)]},
    ],
)
def test_contract_model_rejects_invalid_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        VerifiedContract.model_validate(_payload(**overrides))


# --- Fetching ------------------------------------------------------------------------------------


def test_fetch_asks_for_the_one_record_and_reads_it() -> None:
    asked: list[str] = []

    def get(url: str) -> Reply:
        asked.append(url)
        return Reply(status=200, body=_body())

    contract = fetch_verified_contract(1, CHECKSUMMED, get=get)
    assert asked == [contract_url(1, ADDRESS)]
    assert contract.address == ADDRESS


def test_fetch_reports_a_missing_record_as_not_verified() -> None:
    body = json.dumps({"match": None, "chainId": "1", "address": CHECKSUMMED}).encode()
    with pytest.raises(NotVerifiedError):
        fetch_verified_contract(1, ADDRESS, get=lambda url: Reply(status=404, body=body))
    with pytest.raises(NotVerifiedError):
        fetch_verified_contract(1, ADDRESS, get=lambda url: Reply(status=404, body=b""))


@pytest.mark.parametrize("status", [201, 204, 301, 302, 400, 403, 429, 500, 502, 503])
def test_fetch_reports_any_other_status_as_a_failed_request(status: int) -> None:
    with pytest.raises(RequestFailedError, match=f"status {status}"):
        fetch_verified_contract(
            1, ADDRESS, get=lambda url: Reply(status=status, body=MARKER.encode())
        )


def test_fetch_makes_no_request_for_a_malformed_address_or_chain() -> None:
    def get(url: str) -> Reply:
        raise AssertionError("no request should be made")

    with pytest.raises(DeployedSourceError):
        fetch_verified_contract(1, "0x12", get=get)
    with pytest.raises(DeployedSourceError):
        fetch_verified_contract(0, ADDRESS, get=get)


def test_error_kinds_are_told_apart() -> None:
    assert issubclass(NotVerifiedError, DeployedSourceError)
    assert issubclass(RequestFailedError, DeployedSourceError)
    assert not issubclass(NotVerifiedError, RequestFailedError)
    assert not issubclass(RequestFailedError, NotVerifiedError)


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

    def open(self, request: urllib.request.Request, timeout: float) -> _Response:
        self.requests.append((request, timeout))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _install(monkeypatch: pytest.MonkeyPatch, outcome: _Response | BaseException) -> _Opener:
    opener = _Opener(outcome)
    handlers: list[Any] = []

    def build_opener(*given: Any) -> _Opener:
        handlers.extend(given)
        return opener

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    opener.handlers = handlers  # type: ignore[attr-defined]
    return opener


def test_request_is_sent_with_a_timeout_a_size_limit_and_no_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    response = _Response(200, b'{"ok": true}')
    opener = _install(monkeypatch, response)
    url = contract_url(1, ADDRESS)
    assert http_get(url) == Reply(status=200, body=b'{"ok": true}')
    ((request, timeout),) = opener.requests
    assert request.full_url == url
    assert request.get_method() == "GET"
    assert timeout == REQUEST_TIMEOUT_SECONDS
    assert response.asked_for == [MAX_RESPONSE_BYTES + 1]
    assert opener.handlers == [sourcify._RefuseRedirect]  # type: ignore[attr-defined]
    assert dict(request.header_items()) == {
        "User-agent": "pqc-audit",
        "Accept": "application/json",
    }


@pytest.mark.parametrize(
    "url",
    [
        "https://example.org/server/v2/contract/1/" + ADDRESS,
        "http://sourcify.dev/server/v2/contract/1/" + ADDRESS,
        "https://sourcify.dev.example.org/server/v2/contract/1/" + ADDRESS,
        "https://sourcify.dev@example.org/server/v2/contract/1/" + ADDRESS,
        "https://sourcify.dev/other/" + ADDRESS,
        "https://sourcify.dev/server",
        "file:///etc/passwd",
        "",
    ],
)
def test_request_to_anywhere_else_is_refused_before_it_is_sent(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    opener = _install(monkeypatch, AssertionError("no request should be made"))
    with pytest.raises(RequestFailedError, match="not to the Sourcify server"):
        http_get(url)
    assert opener.requests == []


def test_redirect_is_never_followed() -> None:
    handler = sourcify._RefuseRedirect()
    request = urllib.request.Request(contract_url(1, ADDRESS))
    for code in (301, 302, 303, 307, 308):
        followed = handler.redirect_request(
            request, BytesIO(b""), code, "Moved", Message(), "https://example.org/elsewhere"
        )
        assert followed is None


def test_error_status_is_returned_with_its_body(monkeypatch: pytest.MonkeyPatch) -> None:
    error = urllib.error.HTTPError(
        contract_url(1, ADDRESS), 404, "Not Found", Message(), BytesIO(b'{"match": null}')
    )
    _install(monkeypatch, error)
    assert http_get(contract_url(1, ADDRESS)) == Reply(status=404, body=b'{"match": null}')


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
    with pytest.raises(RequestFailedError) as raised:
        http_get(contract_url(1, ADDRESS))
    assert str(raised.value) == f"the request to Sourcify failed: {type(failure).__name__}"


def test_reply_past_the_size_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sourcify, "MAX_RESPONSE_BYTES", 10)
    _install(monkeypatch, _Response(200, b"x" * 10))
    assert http_get(contract_url(1, ADDRESS)).body == b"x" * 10
    _install(monkeypatch, _Response(200, b"x" * 11))
    with pytest.raises(RequestFailedError, match="larger than 10 bytes"):
        http_get(contract_url(1, ADDRESS))


def test_limits_are_sensible() -> None:
    assert 1 <= REQUEST_TIMEOUT_SECONDS <= 120
    assert 16_000_000 <= MAX_RESPONSE_BYTES <= 128 * 1024 * 1024
    assert 1 <= MAX_IMPLEMENTATIONS <= 256
    assert SERVER_URL == "https://sourcify.dev/server"


# --- Boundaries ----------------------------------------------------------------------------------


def test_fetch_module_holds_no_model_call_and_writes_no_file() -> None:
    for name in ("sourcify.py", "audit.py", "__init__.py"):
        source = (REPO_ROOT / "src" / "deployed" / name).read_text(encoding="utf-8")
        for forbidden in ("openai", "anthropic", "import llm", "from llm", "write_"):
            assert forbidden not in source, (name, forbidden)
        # The built-in that opens a file, not a method such as ``opener.open``.
        assert re.search(r"(?<![.\w])open\(", source) is None, name
        assert "pathlib" not in source
        assert "subprocess" not in source


def test_scanner_holds_no_network_code() -> None:
    for path in sorted((REPO_ROOT / "src" / "scanner").glob("*.py")):
        source = path.read_text(encoding="utf-8")
        for forbidden in ("urllib", "http.client", "socket", "requests", "httpx", "deployed"):
            assert f"import {forbidden}" not in source, (path.name, forbidden)
            assert f"from {forbidden}" not in source, (path.name, forbidden)
