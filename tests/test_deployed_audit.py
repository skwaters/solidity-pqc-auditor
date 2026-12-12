"""Scanning a deployed contract by address (issue #139). No test makes a network call."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from deployed import audit as deployed_audit
from deployed.audit import (
    NOT_USABLE,
    NOT_VERIFIED,
    DeployedScan,
    build_address_report,
    run_address_audit,
    scan_deployed_contract,
    scan_verified_contract,
)
from deployed.sourcify import (
    DeployedSourceError,
    NotVerifiedError,
    Reply,
    RequestFailedError,
    VerifiedContract,
    contract_url,
)
from pipeline import cli
from pipeline.audit import PipelineError
from pipeline.cli import EXIT_NOT_VERIFIED, EXIT_SOURCE_UNAVAILABLE, format_report, run_cli
from pipeline.report_markdown import REPLACEMENT, render_markdown_report, visible_text
from scanner.limits import MAX_UNTRUSTED_FINDINGS, MAX_WINDOW_SIZE
from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)

PROXY = "0x" + "aa" * 20
LOGIC = "0x" + "bb" * 20
SECOND = "0x" + "cc" * 20
PLAIN = "0x" + "dd" * 20

PROXY_SOURCE = "contract Proxy {\n    fallback() external payable {}\n}\n"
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
    "        return ecrecover(h, 27, bytes32(0), bytes32(0));\n"
    "    }\n"
    "}\n"
)


def _reply(
    address: str,
    name: str,
    sources: dict[str, str],
    *,
    main: str | None = None,
    implementations: list[str] | None = None,
    match: str = "exact_match",
    language: str = "Solidity",
    remappings: list[str] | None = None,
) -> Reply:
    declaring = main if main is not None else next(iter(sources))
    record = {
        "match": match,
        "chainId": "1",
        "address": address,
        "sources": {key: {"content": text} for key, text in sources.items()},
        "compilation": {
            "language": language,
            "name": name,
            "fullyQualifiedName": f"{declaring}:{name}",
            "compilerSettings": {"remappings": remappings or []},
        },
        "proxyResolution": {
            "isProxy": bool(implementations),
            "implementations": [{"address": item} for item in implementations or []],
        },
    }
    return Reply(status=200, body=json.dumps(record).encode("utf-8"))


MISSING = Reply(status=404, body=b'{"match": null}')
TOKEN_SOURCES = {"src/Token.sol": TOKEN_SOURCE, "src/lib/ECDSA.sol": RECOVER_SOURCE}


class _Server:
    """Answers requests from a table and records what was asked."""

    def __init__(self, replies: dict[str, Reply]) -> None:
        self.replies = {contract_url(1, address): reply for address, reply in replies.items()}
        self.asked: list[str] = []

    def __call__(self, url: str) -> Reply:
        self.asked.append(url)
        return self.replies.get(url, MISSING)

    @property
    def addresses(self) -> list[str]:
        return [url.split("/")[-1].split("?")[0] for url in self.asked]


def _proxy_server(**logic: Any) -> _Server:
    return _Server(
        {
            PROXY: _reply(PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[LOGIC]),
            LOGIC: _reply(LOGIC, "Token", TOKEN_SOURCES, **logic),
        }
    )


def _where(scan: DeployedScan) -> list[tuple[str, str, int]]:
    return [
        (item.contract.address, str(sink["file_path"]), int(sink["line_number"]))
        for item in scan.scanned
        for sink in item.sinks
    ]


# --- One contract --------------------------------------------------------------------------------


def test_contract_is_fetched_and_scanned() -> None:
    server = _Server({PLAIN: _reply(PLAIN, "Token", TOKEN_SOURCES)})
    scan = scan_deployed_contract(PLAIN.upper().replace("0X", "0x"), get=server)
    assert server.addresses == [PLAIN]
    assert (scan.chain_id, scan.address, scan.unavailable) == (1, PLAIN, ())
    (item,) = scan.scanned
    assert (item.role, item.sources_scanned, item.unresolved_imports) == ("contract", 2, 0)
    assert _where(scan) == [(PLAIN, "src/Token.sol", 4), (PLAIN, "src/lib/ECDSA.sol", 3)]
    assert scan.sink_count == 2


def test_only_the_sources_the_contract_imports_are_scanned() -> None:
    """Regression: a published set held a second copy of a library, and it was reported twice."""
    sources = {
        **TOKEN_SOURCES,
        "copy/src/lib/ECDSA.sol": RECOVER_SOURCE,
        "test/Unused.sol": RECOVER_SOURCE,
    }
    server = _Server({PLAIN: _reply(PLAIN, "Token", sources, main="src/Token.sol")})
    scan = scan_deployed_contract(PLAIN, get=server)
    (item,) = scan.scanned
    assert (len(item.contract.sources), item.sources_scanned) == (4, 2)
    assert _where(scan) == [(PLAIN, "src/Token.sol", 4), (PLAIN, "src/lib/ECDSA.sol", 3)]


def test_every_source_is_scanned_when_an_import_cannot_be_followed() -> None:
    sources = {
        "src/Token.sol": 'import "missing/Thing.sol";\n' + TOKEN_SOURCE,
        "src/lib/ECDSA.sol": RECOVER_SOURCE,
        "other/ECDSA.sol": RECOVER_SOURCE,
        "notes.txt": "ecrecover(",
    }
    server = _Server({PLAIN: _reply(PLAIN, "Token", sources, main="src/Token.sol")})
    (item,) = scan_deployed_contract(PLAIN, get=server).scanned
    assert (item.sources_scanned, item.unresolved_imports) == (3, 1)
    assert sorted({str(sink["file_path"]) for sink in item.sinks}) == [
        "other/ECDSA.sol",
        "src/Token.sol",
        "src/lib/ECDSA.sol",
    ]


def test_remapped_import_counts_as_followed() -> None:
    sources = {
        "src/Token.sol": TOKEN_SOURCE.replace("./lib/ECDSA.sol", "pkg/ECDSA.sol"),
        "lib/pkg/src/ECDSA.sol": RECOVER_SOURCE,
        "unused/ECDSA.sol": RECOVER_SOURCE,
    }
    reply = _reply(PLAIN, "Token", sources, main="src/Token.sol", remappings=["pkg/=lib/pkg/src/"])
    (item,) = scan_deployed_contract(PLAIN, get=_Server({PLAIN: reply})).scanned
    assert (item.sources_scanned, item.unresolved_imports) == (2, 0)


def test_remapped_import_supplies_the_constant_a_call_goes_through() -> None:
    """The call is a finding only when the constant behind it is read through the remapping."""
    sources = {
        "src/Caller.sol": (
            'import "pkg/Constants.sol";\n'
            "contract Caller {\n"
            "    function f(bytes memory input) external view returns (bool ok) {\n"
            "        (ok, ) = MODEXP.staticcall(input);\n"
            "    }\n"
            "}\n"
        ),
        "lib/pkg/src/Constants.sol": "address constant MODEXP = address(0x05);\n",
    }
    remapped = _reply(
        PLAIN, "Caller", sources, main="src/Caller.sol", remappings=["pkg/=lib/pkg/src/"]
    )
    scan = scan_deployed_contract(PLAIN, get=_Server({PLAIN: remapped}))
    assert _where(scan) == [(PLAIN, "src/Caller.sol", 4)]
    assert scan.scanned[0].unresolved_imports == 0

    unmapped = _reply(PLAIN, "Caller", sources, main="src/Caller.sol")
    scan = scan_deployed_contract(PLAIN, get=_Server({PLAIN: unmapped}))
    assert _where(scan) == []
    assert scan.scanned[0].unresolved_imports == 1


def test_contract_that_is_not_verified_raises() -> None:
    with pytest.raises(NotVerifiedError):
        scan_deployed_contract(PLAIN, get=_Server({}))


def test_contract_in_another_language_raises() -> None:
    server = _Server({PLAIN: _reply(PLAIN, "Token", TOKEN_SOURCES, language="Vyper")})
    with pytest.raises(DeployedSourceError, match="not written in Solidity"):
        scan_deployed_contract(PLAIN, get=server)


@pytest.mark.parametrize("address", ["", "0x12", "not-an-address", PLAIN + "0"])
def test_malformed_address_makes_no_request(address: str) -> None:
    server = _Server({})
    with pytest.raises(DeployedSourceError):
        scan_deployed_contract(address, get=server)
    assert server.asked == []


@pytest.mark.parametrize("window_size", [-1, MAX_WINDOW_SIZE + 1])
def test_window_size_outside_its_limits_makes_no_request(window_size: int) -> None:
    server = _Server({PLAIN: _reply(PLAIN, "Token", TOKEN_SOURCES)})
    with pytest.raises(PipelineError, match="window_size"):
        scan_deployed_contract(PLAIN, window_size=window_size, get=server)
    assert server.asked == []


@pytest.mark.parametrize(("window_size", "lines"), [(0, 1), (1, 3), (MAX_WINDOW_SIZE, 6)])
def test_window_size_sets_the_context_of_each_finding(window_size: int, lines: int) -> None:
    server = _Server({PLAIN: _reply(PLAIN, "Token", TOKEN_SOURCES)})
    scan = scan_deployed_contract(PLAIN, window_size=window_size, get=server)
    context = str(scan.scanned[0].sinks[0]["context_window"])
    assert len(context.splitlines()) == lines


def test_contract_with_more_findings_than_the_limit_is_refused() -> None:
    body = "contract Many {\n" + "    function f() { ecrecover(h, v, r, s); }\n" * (
        MAX_UNTRUSTED_FINDINGS + 1
    )
    server = _Server({PLAIN: _reply(PLAIN, "Many", {"Many.sol": body + "}\n"})})
    with pytest.raises(DeployedSourceError) as raised:
        scan_deployed_contract(PLAIN, get=server)
    assert str(raised.value) == (
        f"the source of {PLAIN} is too large: more than {MAX_UNTRUSTED_FINDINGS} findings"
    )


def test_chain_id_is_used_in_the_request() -> None:
    asked: list[str] = []

    def get(url: str) -> Reply:
        asked.append(url)
        return MISSING

    with pytest.raises(NotVerifiedError):
        scan_deployed_contract(PLAIN, chain_id=8453, get=get)
    assert asked == [contract_url(8453, PLAIN)]


# --- A proxy and its implementations -------------------------------------------------------------


def test_proxy_implementation_is_fetched_and_scanned() -> None:
    server = _proxy_server()
    scan = scan_deployed_contract(PROXY, get=server)
    assert server.addresses == [PROXY, LOGIC]
    assert [(item.role, item.contract.name) for item in scan.scanned] == [
        ("contract", "Proxy"),
        ("implementation", "Token"),
    ]
    assert _where(scan) == [(LOGIC, "src/Token.sol", 4), (LOGIC, "src/lib/ECDSA.sol", 3)]
    assert scan.address == PROXY


def test_implementations_are_not_fetched_when_turned_off() -> None:
    server = _proxy_server()
    scan = scan_deployed_contract(PROXY, follow_implementations=False, get=server)
    assert server.addresses == [PROXY]
    assert [item.role for item in scan.scanned] == ["contract"]
    assert scan.scanned[0].contract.implementations == [LOGIC]
    assert scan.unavailable == ()


def test_implementation_that_is_not_verified_is_listed_as_not_scanned() -> None:
    server = _Server(
        {PROXY: _reply(PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[LOGIC])}
    )
    scan = scan_deployed_contract(PROXY, get=server)
    assert [item.role for item in scan.scanned] == ["contract"]
    assert scan.unavailable == ((LOGIC, NOT_VERIFIED),)


def test_implementation_that_cannot_be_used_is_listed_as_not_scanned() -> None:
    scan = scan_deployed_contract(PROXY, get=_proxy_server(language="Vyper"))
    assert scan.unavailable == ((LOGIC, NOT_USABLE),)
    assert scan.sink_count == 0


@pytest.mark.parametrize("status", [429, 500, 503])
def test_failed_request_for_an_implementation_gives_no_partial_result(status: int) -> None:
    server = _proxy_server()
    server.replies[contract_url(1, LOGIC)] = Reply(status=status, body=b"")
    with pytest.raises(RequestFailedError, match=f"status {status}"):
        scan_deployed_contract(PROXY, get=server)


def test_each_implementation_is_fetched_once_in_order_and_only_one_level_deep() -> None:
    server = _Server(
        {
            PROXY: _reply(
                PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[LOGIC, SECOND, LOGIC]
            ),
            LOGIC: _reply(LOGIC, "Token", TOKEN_SOURCES, implementations=[PLAIN]),
            SECOND: _reply(SECOND, "ECDSA", {"ECDSA.sol": RECOVER_SOURCE}),
            PLAIN: _reply(PLAIN, "Token", TOKEN_SOURCES),
        }
    )
    scan = scan_deployed_contract(PROXY, get=server)
    assert server.addresses == [PROXY, LOGIC, SECOND]
    assert [item.contract.address for item in scan.scanned] == [PROXY, LOGIC, SECOND]
    assert scan.sink_count == 3


# --- The report ----------------------------------------------------------------------------------


def test_report_names_the_address_and_source_of_each_finding() -> None:
    report = run_address_audit(PROXY, get=_proxy_server(match="match"))
    assert isinstance(report, AuditReport)
    assert [(finding.file_path, finding.line_number) for finding in report.findings] == [
        (f"{LOGIC}:src/Token.sol", 4),
        (f"{LOGIC}:src/lib/ECDSA.sol", 3),
    ]
    first, second = report.findings
    assert second.primitive_type is PrimitiveType.ECRECOVER
    assert first.usage_category is UsageCategory.OTHER
    assert first.migration_difficulty is MigrationDifficulty.UNKNOWN
    assert "ecrecover" in second.sink_line
    assert AuditReport.model_validate_json(report.model_dump_json()) == report


def test_report_summary_says_what_was_scanned() -> None:
    report = run_address_audit(PROXY, get=_proxy_server(match="match"))
    assert report.summary == (
        f"scan-only: {PROXY} on chain 1, source from Sourcify; 2 cryptographic sinks; "
        "semantic fields unset (OTHER / UNKNOWN). "
        f"Contract {PROXY} Proxy (proxy): 1 published source, 1 used by the contract and "
        "scanned, 0 sinks. "
        f"Implementation {LOGIC} Token: 2 published sources, 2 used by the contract and "
        "scanned, 2 sinks, bytecode match only."
    )


def test_report_summary_says_what_could_not_be_scanned() -> None:
    server = _Server(
        {
            PROXY: _reply(
                PROXY, "Proxy", {"Proxy.sol": PROXY_SOURCE}, implementations=[LOGIC, SECOND]
            ),
            SECOND: _reply(SECOND, "Token", TOKEN_SOURCES, language="Yul"),
        }
    )
    summary = run_address_audit(PROXY, get=server).summary
    assert f"Implementation {LOGIC} was not scanned: not verified on Sourcify." in summary
    assert (
        f"Implementation {SECOND} was not scanned: its verified source cannot be used." in summary
    )
    assert "0 cryptographic sinks" in summary


def test_report_summary_says_when_every_source_was_scanned() -> None:
    sources = {"src/Token.sol": 'import "missing/A.sol";\nimport "missing/B.sol";\n' + TOKEN_SOURCE}
    server = _Server({PLAIN: _reply(PLAIN, "Token", sources)})
    summary = run_address_audit(PLAIN, get=server).summary
    assert (
        "1 published source, all 1 Solidity sources scanned because 3 imports could not be "
        "followed, 1 sink."
    ) in summary


def test_report_for_one_sink_uses_the_singular() -> None:
    source = RECOVER_SOURCE.replace("library ECDSA", "contract Recoverer").replace(
        "internal pure", "public pure"
    )
    server = _Server({PLAIN: _reply(PLAIN, "Recoverer", {"Recoverer.sol": source})})
    summary = run_address_audit(PLAIN, get=server).summary
    assert "; 1 cryptographic sink;" in summary
    assert "1 published source, 1 used by the contract and scanned, 1 sink." in summary


def test_scanning_a_fetched_contract_needs_no_request() -> None:
    contract = VerifiedContract(
        chain_id=1,
        address=PLAIN,
        name="Token",
        source_name="src/Token.sol",
        match="exact_match",
        sources=TOKEN_SOURCES,
    )
    scanned = scan_verified_contract(contract, "implementation", window_size=0)
    assert (scanned.role, len(scanned.sinks), scanned.sources_scanned) == ("implementation", 2, 2)
    report = build_address_report(
        DeployedScan(chain_id=1, address=PLAIN, scanned=(scanned,), unavailable=())
    )
    assert report.finding_count == 2


# --- Text that could act on a terminal -----------------------------------------------------------

HOSTILE_LINE = "        ecrecover(h, 27, r, s); // \x1b[2K\x1b[1A‮gnp.sol \x9b0m é\ttab"


def _hostile_report() -> AuditReport:
    source = "contract H {\n    function f() public {\n" + HOSTILE_LINE + "\n    }\n}\n"
    server = _Server({PLAIN: _reply(PLAIN, "H", {"H.sol": source})})
    return run_address_audit(PLAIN, get=server)


def test_report_keeps_the_source_line_exactly() -> None:
    (finding,) = _hostile_report().findings
    assert finding.sink_line == HOSTILE_LINE


def test_address_report_as_json_is_plain_ascii_and_loses_nothing() -> None:
    report = _hostile_report()
    text = format_report(report, "json", ascii_only=True)
    assert text.isascii()
    assert "\x1b" not in text
    assert "\\u001b[2K" in text
    assert "\\u202e" in text
    assert "\\u00e9" in text
    assert AuditReport.model_validate_json(text) == report


def test_report_as_json_is_unchanged_for_a_path_scan() -> None:
    report = _hostile_report()
    assert format_report(report, "json") == report.model_dump_json(indent=2)
    assert "é" in format_report(report, "json")


def test_markdown_report_shows_control_characters_as_placeholders() -> None:
    text = render_markdown_report(_hostile_report())
    for character in ("\x1b", "‮", "\x9b"):
        assert character not in text
    assert f"// {REPLACEMENT}[2K{REPLACEMENT}[1A{REPLACEMENT}gnp.sol {REPLACEMENT}0m é\ttab" in text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("plain text", "plain text"),
        ("tab\tand\nline", "tab\tand\nline"),
        ("é ü 漢字 🙂", "é ü 漢字 🙂"),
        ("a\x00b", f"a{REPLACEMENT}b"),
        ("a\x1b[31mb", f"a{REPLACEMENT}[31mb"),
        ("a\rb", f"a{REPLACEMENT}b"),
        ("a\x7fb", f"a{REPLACEMENT}b"),
        ("a\x9bb", f"a{REPLACEMENT}b"),
        ("a​b", f"a{REPLACEMENT}b"),
        ("a‮b", f"a{REPLACEMENT}b"),
        ("a⁦b", f"a{REPLACEMENT}b"),
        ("a﻿b", f"a{REPLACEMENT}b"),
        ("a\ud800b", f"a{REPLACEMENT}b"),
        ("", ""),
    ],
)
def test_control_and_formatting_characters_are_made_visible(text: str, expected: str) -> None:
    assert visible_text(text) == expected


def test_markdown_report_makes_every_quoted_field_visible() -> None:
    finding = CryptographicFinding(
        file_path="a\x1b.sol",
        line_number=1,
        primitive_type=PrimitiveType.ECRECOVER,
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern="ecrecover\x1b",
        sink_line="x\x1b",
        context_window="x",
        rationale="because\x1b",
        migration_guidance="do\x1b this",
    )
    text = render_markdown_report(AuditReport(findings=[finding], summary="sum\x1bmary"))
    assert "\x1b" not in text
    assert text.count(REPLACEMENT) == 6


# --- The command line ----------------------------------------------------------------------------


def _patch_audit(monkeypatch: pytest.MonkeyPatch, outcome: AuditReport | Exception) -> list[Any]:
    calls: list[Any] = []

    def fake(address: str, **options: Any) -> AuditReport:
        calls.append((address, options))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(cli, "run_address_audit", fake)
    return calls


def test_cli_scans_an_address_and_prints_ascii_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = _hostile_report()
    calls = _patch_audit(monkeypatch, report)
    assert run_cli(["--address", PLAIN]) == 0
    printed = capsys.readouterr().out
    assert printed.isascii()
    assert AuditReport.model_validate_json(printed) == report
    assert calls == [(PLAIN, {"chain_id": 1, "window_size": 15, "follow_implementations": True})]


def test_cli_passes_the_address_options_through(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _patch_audit(monkeypatch, AuditReport())
    arguments = ["--address", PLAIN, "--chain-id", "8453", "--window-size", "3"]
    assert run_cli([*arguments, "--no-implementations"]) == 0
    assert calls == [(PLAIN, {"chain_id": 8453, "window_size": 3, "follow_implementations": False})]


def test_cli_writes_an_address_report_as_markdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_audit(monkeypatch, _hostile_report())
    out = tmp_path / "report.md"
    assert run_cli(["--address", PLAIN, "--format", "markdown", "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Solidity PQC Audit Report\n")
    assert f"`{PLAIN}:H.sol:3`" in text
    assert "\x1b" not in text


@pytest.mark.parametrize(
    ("error", "code", "printed"),
    [
        (
            NotVerifiedError("the contract is not verified on Sourcify"),
            EXIT_NOT_VERIFIED,
            "not verified",
        ),
        (RequestFailedError("Sourcify answered with status 503"), EXIT_SOURCE_UNAVAILABLE, "503"),
        (DeployedSourceError("the reply is not JSON"), EXIT_SOURCE_UNAVAILABLE, "not JSON"),
        (PipelineError("window_size must be between 0 and 200"), 2, "window_size"),
    ],
)
def test_cli_reports_each_failure_with_its_own_exit_code(
    error: Exception,
    code: int,
    printed: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _patch_audit(monkeypatch, error)
    assert run_cli(["--address", PLAIN]) == code
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("error: ")
    assert printed in captured.err


def test_cli_exit_codes_are_distinct() -> None:
    assert len({0, 1, 2, 3, 4, EXIT_NOT_VERIFIED, EXIT_SOURCE_UNAVAILABLE}) == 7


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ([], "give a path or --address"),
        (["Token.sol", "--address", PLAIN], "give a path or --address"),
        (["Token.sol", "--chain-id", "10"], "need --address"),
        (["Token.sol", "--no-implementations"], "need --address"),
        (["--address", PLAIN, "--mode", "full"], "--address supports scan-only"),
        (["--address", PLAIN, "--index", "index.json"], "--index is used in full mode"),
        (["--address", PLAIN, "--chain-id", "one"], "invalid int value"),
        (["--address"], "expected one argument"),
    ],
)
def test_cli_refuses_options_that_do_not_go_together(
    arguments: list[str],
    message: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls = _patch_audit(monkeypatch, AuditReport())
    with pytest.raises(SystemExit) as raised:
        run_cli(arguments)
    assert raised.value.code == 2
    assert message in capsys.readouterr().err
    assert calls == []


def test_cli_with_a_malformed_address_makes_no_request(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def get(url: str) -> Reply:
        raise AssertionError("no request should be made")

    monkeypatch.setattr(deployed_audit, "http_get", get)
    assert run_cli(["--address", "0x1234"]) == EXIT_SOURCE_UNAVAILABLE
    assert "0x followed by 40 hexadecimal" in capsys.readouterr().err


def test_cli_still_scans_a_path(capsys: pytest.CaptureFixture[str]) -> None:
    golden = Path(__file__).resolve().parents[1] / "evals" / "golden_dataset" / "ECDSA.sol"
    assert run_cli([str(golden)]) == 0
    report = AuditReport.model_validate_json(capsys.readouterr().out)
    assert report.finding_count == 1
