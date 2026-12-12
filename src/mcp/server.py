"""Minimal MCP-style tool handlers for audits and stored findings."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from corpus.index import CorpusError, get_finding, load_findings_index, search_findings
from pipeline.audit import AuditMode, PipelineError, run_path_audit

SERVER_NAME = "solidity-pqc-auditor"
SERVER_VERSION = "0.4.0"


class McpToolError(Exception):
    """Structured MCP tool failure."""

    def __init__(self, message: str, *, code: str = "invalid_request") -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


def list_tools() -> list[dict[str, str]]:
    """Return the tools this server exposes."""
    return [
        {
            "name": "health",
            "description": "Return server capability status.",
        },
        {
            "name": "scan_path",
            "description": "Run a scan-only audit for a local Solidity path.",
        },
        {
            "name": "search_findings",
            "description": "Search a stored findings index.",
        },
        {
            "name": "get_finding",
            "description": "Fetch one stored finding by stable id.",
        },
    ]


def _require_path(arguments: dict[str, Any], key: str = "path") -> Path:
    raw = arguments.get(key)
    if not isinstance(raw, str) or not raw.strip():
        raise McpToolError(f"{key} must be a non-empty string", code="invalid_argument")
    return Path(raw)


def scan_path_tool(arguments: dict[str, Any]) -> dict[str, Any]:
    """Run a scan-only audit and return AuditReport JSON data."""
    path = _require_path(arguments)
    mode = str(arguments.get("mode", AuditMode.SCAN_ONLY.value))
    if mode not in {AuditMode.SCAN_ONLY.value, AuditMode.FULL.value}:
        raise McpToolError(f"unsupported mode: {mode}", code="invalid_argument")
    if not path.exists():
        raise McpToolError(f"path does not exist: {path}", code="not_found")
    if path.is_file() and path.suffix.lower() != ".sol":
        raise McpToolError(f"expected a .sol file, got: {path}", code="invalid_argument")
    try:
        report = run_path_audit(path, mode=mode)
    except PipelineError as exc:
        raise McpToolError(str(exc), code="invalid_argument") from exc
    payload = json.loads(report.model_dump_json())
    if not isinstance(payload, dict):
        raise McpToolError("audit report serialization failed", code="internal")
    return payload


def search_findings_tool(arguments: dict[str, Any]) -> dict[str, Any]:
    """Search stored findings and return citation fields."""
    index_path = _require_path(arguments, "index_path")
    try:
        index = load_findings_index(index_path)
    except CorpusError as exc:
        raise McpToolError(str(exc), code="not_found") from exc
    primitive = arguments.get("primitive")
    corpus_id = arguments.get("corpus_id")
    file_path = arguments.get("file_path")
    matches = search_findings(
        index,
        corpus_id=str(corpus_id) if isinstance(corpus_id, str) else None,
        primitive=str(primitive) if isinstance(primitive, str) else None,
        file_path=str(file_path) if isinstance(file_path, str) else None,
    )
    return {"findings": [json.loads(item.model_dump_json()) for item in matches]}


def get_finding_tool(arguments: dict[str, Any]) -> dict[str, Any]:
    """Return one stored finding by id."""
    index_path = _require_path(arguments, "index_path")
    finding_id = arguments.get("finding_id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise McpToolError("finding_id must be a non-empty string", code="invalid_argument")
    try:
        index = load_findings_index(index_path)
        finding = get_finding(index, finding_id)
    except CorpusError as exc:
        code = (
            "not_found"
            if "unknown" in str(exc) or "does not exist" in str(exc)
            else "invalid_argument"
        )
        raise McpToolError(str(exc), code=code) from exc
    payload = json.loads(finding.model_dump_json())
    if not isinstance(payload, dict):
        raise McpToolError("finding serialization failed", code="internal")
    return payload


def call_tool(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Dispatch one MCP tool call and return a structured result."""
    args = arguments or {}
    try:
        if name == "health":
            return {"ok": True, "result": {"status": "ok", "server": SERVER_NAME}}
        if name == "scan_path":
            return {"ok": True, "result": scan_path_tool(args)}
        if name == "search_findings":
            return {"ok": True, "result": search_findings_tool(args)}
        if name == "get_finding":
            return {"ok": True, "result": get_finding_tool(args)}
        raise McpToolError(f"unknown tool: {name}", code="not_found")
    except McpToolError as exc:
        return {"ok": False, "error": exc.as_dict()}


def handle_jsonrpc(message: dict[str, Any]) -> dict[str, Any]:
    """Handle one JSON-RPC MCP request."""
    request_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}
    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": "2024-11-05",
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "capabilities": {"tools": {}},
        }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": list_tools()}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "params must be an object"},
            }
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        called = call_tool(name, arguments)
        return {"jsonrpc": "2.0", "id": request_id, "result": called}
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32601, "message": f"method not found: {method}"},
    }


def serve_stdio() -> None:
    """Read newline-delimited JSON-RPC messages from stdin and write responses."""
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "parse error"},
                    }
                )
                + "\n"
            )
            sys.stdout.flush()
            continue
        if not isinstance(message, dict):
            continue
        response = handle_jsonrpc(message)
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


def main() -> None:
    """MCP stdio entrypoint."""
    serve_stdio()


if __name__ == "__main__":
    main()
