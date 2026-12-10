"""Tests for MCP audit and index-search handlers."""

from __future__ import annotations

import io
import json
import tomllib
from importlib.metadata import entry_points
from pathlib import Path

import pytest

from corpus.index import scan_corpus, write_findings_index
from mcp.server import call_tool, handle_jsonrpc, list_tools, main, serve_stdio

REPO_ROOT = Path(__file__).resolve().parents[1]
ECDSA = REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol"
SEED = REPO_ROOT / "corpus" / "seed_manifest.json"


def test_list_tools_includes_scan_and_search() -> None:
    names = {tool["name"] for tool in list_tools()}
    assert {"health", "scan_path", "search_findings", "get_finding"} <= names


def test_scan_path_returns_ecdsa_citation() -> None:
    result = call_tool("scan_path", {"path": str(ECDSA)})
    assert result["ok"] is True
    findings = result["result"]["findings"]
    assert any(
        item["line_number"] == 148 and item["matched_pattern"] == "ecrecover" for item in findings
    )


def test_scan_missing_path_returns_structured_error(tmp_path: Path) -> None:
    result = call_tool("scan_path", {"path": str(tmp_path / "missing.sol")})
    assert result["ok"] is False
    assert result["error"]["code"] == "not_found"
    assert "does not exist" in result["error"]["message"]


def test_scan_non_solidity_path_returns_structured_error(tmp_path: Path) -> None:
    target = tmp_path / "notes.txt"
    target.write_text("not solidity\n", encoding="utf-8")
    result = call_tool("scan_path", {"path": str(target)})
    assert result["ok"] is False
    assert result["error"]["code"] == "invalid_argument"


def test_scan_empty_path_returns_structured_error() -> None:
    result = call_tool("scan_path", {"path": ""})
    assert result["ok"] is False
    assert result["error"]["code"] == "invalid_argument"


def test_unknown_tool_returns_structured_error() -> None:
    result = call_tool("nope", {})
    assert result["ok"] is False
    assert result["error"]["code"] == "not_found"


def test_search_findings_by_primitive(tmp_path: Path) -> None:
    index_path = tmp_path / "index.json"
    write_findings_index(scan_corpus(SEED), index_path)
    result = call_tool(
        "search_findings",
        {"index_path": str(index_path), "primitive": "ECRECOVER"},
    )
    assert result["ok"] is True
    findings = result["result"]["findings"]
    assert findings
    assert all(item["primitive_type"] == "ECRECOVER" for item in findings)
    assert all("line_number" in item and "sink_line" in item for item in findings)


def test_search_with_no_matches_returns_empty_list(tmp_path: Path) -> None:
    index_path = tmp_path / "index.json"
    write_findings_index(scan_corpus(SEED), index_path)
    result = call_tool(
        "search_findings",
        {"index_path": str(index_path), "primitive": "RSA"},
    )
    assert result["ok"] is True
    assert result["result"]["findings"] == []


def test_get_finding_returns_citation_fields(tmp_path: Path) -> None:
    index = scan_corpus(SEED)
    index_path = tmp_path / "index.json"
    write_findings_index(index, index_path)
    finding = next(item for entry in index.entries for item in entry.findings)
    result = call_tool(
        "get_finding",
        {"index_path": str(index_path), "finding_id": finding.finding_id},
    )
    assert result["ok"] is True
    assert result["result"]["file_path"] == finding.file_path
    assert result["result"]["line_number"] == finding.line_number
    assert result["result"]["sink_line"] == finding.sink_line


def test_get_unknown_finding_returns_structured_error(tmp_path: Path) -> None:
    index_path = tmp_path / "index.json"
    write_findings_index(scan_corpus(SEED), index_path)
    result = call_tool(
        "get_finding",
        {"index_path": str(index_path), "finding_id": "missing-id"},
    )
    assert result["ok"] is False
    assert result["error"]["code"] == "not_found"


def test_jsonrpc_tools_call_scan() -> None:
    response = handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "scan_path", "arguments": {"path": str(ECDSA)}},
        }
    )
    assert response["id"] == 1
    assert response["result"]["ok"] is True


def test_jsonrpc_unknown_method() -> None:
    response = handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "nope"})
    assert response["error"]["code"] == -32601


def test_pyproject_installs_mcp_command() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = pyproject["project"]["scripts"]
    assert scripts["pqc-audit"] == "pipeline.cli:main"
    assert scripts["pqc-audit-mcp"] == "mcp.server:main"


def test_installed_metadata_exposes_mcp_command() -> None:
    matches = [
        entry for entry in entry_points(group="console_scripts") if entry.name == "pqc-audit-mcp"
    ]
    assert matches
    assert matches[0].value == "mcp.server:main"


def test_stdio_lists_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    serve_stdio()
    response = json.loads(stdout.getvalue())
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert response["id"] == 7
    assert {"health", "scan_path", "search_findings", "get_finding"} <= names


def test_stdio_parse_error_for_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    stdin = io.StringIO("{not-json\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    serve_stdio()
    response = json.loads(stdout.getvalue())
    assert response["error"]["code"] == -32700
    assert response["error"]["message"] == "parse error"
    assert response["id"] is None


def test_stdio_skips_blank_lines_and_non_object_messages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stdin = io.StringIO(
        "\n"
        + json.dumps(["not", "an", "object"])
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "initialize"})
        + "\n"
    )
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    serve_stdio()
    lines = [line for line in stdout.getvalue().splitlines() if line]
    assert len(lines) == 1
    response = json.loads(lines[0])
    assert response["id"] == 3
    assert response["result"]["serverInfo"]["name"] == "solidity-pqc-auditor"


def test_main_starts_stdio_server(monkeypatch: pytest.MonkeyPatch) -> None:
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    main()
    response = json.loads(stdout.getvalue())
    assert response["id"] == 4
    assert response["result"]["tools"]


def test_docs_page_documents_mcp_command() -> None:
    html = (REPO_ROOT / "website" / "docs.html").read_text(encoding="utf-8")
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "pqc-audit-mcp" in html
    assert "pqc-audit-mcp" in readme
