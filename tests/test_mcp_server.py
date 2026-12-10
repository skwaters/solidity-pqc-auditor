"""Tests for MCP audit and index-search handlers."""

from __future__ import annotations

from pathlib import Path

from corpus.index import scan_corpus, write_findings_index
from mcp.server import call_tool, handle_jsonrpc, list_tools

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
