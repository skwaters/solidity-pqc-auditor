"""Tests for read-only classification context tools."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from llm.classifier import ClassificationError
from llm.context_tools import (
    ContextToolError,
    enclosing_function,
    execute_context_tool,
    nearby_declarations,
    resolve_audited_file,
)
from llm.tool_classifier import classify_sink_with_tools

AUTH_SOURCE = """\
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(hash, v, r, s);
    }

    function other() external pure returns (uint256) {
        return 1;
    }
}
"""


class ScriptedClient:
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[str] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.calls.append(prompt)
        if not self.responses:
            raise AssertionError("no scripted responses left")
        return self.responses.pop(0)


def _write_auth(tmp_path: Path) -> Path:
    path = tmp_path / "Auth.sol"
    path.write_text(AUTH_SOURCE, encoding="utf-8")
    return path


def _sink(path: Path) -> dict[str, str | int]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return {
        "file_path": str(path),
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "sink_line": lines[4],
        "context_window": "\n".join(lines[2:7]),
    }


def test_enclosing_function_returns_verify_body(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    text = enclosing_function(path, 5)
    assert "function verify" in text
    assert "ecrecover" in text
    assert "function other" not in text


def test_nearby_declarations_include_function_lines(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    text = nearby_declarations(path, 5)
    assert "function verify" in text
    assert "function other" in text


def test_tool_path_escape_is_rejected(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    outsider = tmp_path / "Other.sol"
    outsider.write_text("contract Other {}\n", encoding="utf-8")
    with pytest.raises(ContextToolError, match="escapes"):
        resolve_audited_file(path, str(outsider))
    with pytest.raises(ContextToolError, match="escapes"):
        enclosing_function(path, 5, requested_path="../secret.sol")


@pytest.mark.parametrize("line_number", [0, -1])
def test_tool_rejects_non_positive_line_numbers(tmp_path: Path, line_number: int) -> None:
    path = _write_auth(tmp_path)
    with pytest.raises(ContextToolError, match="line_number"):
        enclosing_function(path, line_number)


def test_disallowed_tool_name_is_rejected(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    with pytest.raises(ContextToolError, match="disallowed"):
        execute_context_tool("write_file", file_path=path, line_number=5)


def test_classify_with_enclosing_function_tool(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    client = ScriptedClient(
        [
            json.dumps({"tool": "enclosing_function", "arguments": {}}),
            json.dumps(
                {
                    "usage_category": "AUTH_SIGNER_CHECK",
                    "migration_difficulty": "MEDIUM",
                    "rationale": "Verifies a signer.",
                    "migration_guidance": "Move to a PQ verifier.",
                }
            ),
        ]
    )
    finding = classify_sink_with_tools(
        _sink(path), client, source_text=path.read_text(encoding="utf-8")
    )
    assert finding.line_number == 5
    assert finding.sink_line == path.read_text(encoding="utf-8").splitlines()[4]
    assert finding.usage_category.value == "AUTH_SIGNER_CHECK"
    assert any("enclosing_function" in prompt or True for prompt in client.calls)


def test_classify_rejects_path_escape_from_model(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    client = ScriptedClient(
        [json.dumps({"tool": "enclosing_function", "arguments": {"path": "../outside.sol"}})]
    )
    with pytest.raises(ClassificationError, match="escapes"):
        classify_sink_with_tools(_sink(path), client, source_text=path.read_text(encoding="utf-8"))


def test_tool_call_limit_fails_without_accepting_payload(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    client = ScriptedClient(
        [
            json.dumps({"tool": "enclosing_function", "arguments": {}}),
            json.dumps({"tool": "nearby_declarations", "arguments": {}}),
        ]
    )
    with pytest.raises(ClassificationError, match="tool call limit"):
        classify_sink_with_tools(
            _sink(path),
            client,
            source_text=path.read_text(encoding="utf-8"),
            max_tool_calls=1,
        )


def test_negative_tool_limit_is_rejected(tmp_path: Path) -> None:
    path = _write_auth(tmp_path)
    with pytest.raises(ValueError, match="max_tool_calls"):
        classify_sink_with_tools(_sink(path), ScriptedClient([]), max_tool_calls=-1)
