"""Tests for the bounded investigation loop."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from llm.investigation import InvestigationError, investigate_sink

AUTH_SOURCE = """\
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(hash, v, r, s);
    }
}
"""


class ScriptedClient:
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)

    def complete(self, prompt: str, *, model: str) -> str:
        if not self.responses:
            raise AssertionError("no scripted responses left")
        return self.responses.pop(0)


def _fixture(tmp_path: Path) -> tuple[Path, dict[str, str | int], str]:
    path = tmp_path / "Auth.sol"
    path.write_text(AUTH_SOURCE, encoding="utf-8")
    lines = AUTH_SOURCE.splitlines()
    sink = {
        "file_path": str(path),
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "sink_line": lines[4],
        "context_window": "\n".join(lines[2:6]),
    }
    return path, sink, AUTH_SOURCE


def test_multi_step_investigation_returns_classified_finding(tmp_path: Path) -> None:
    _path, sink, source = _fixture(tmp_path)
    client = ScriptedClient(
        [
            json.dumps({"tool": "enclosing_function", "arguments": {}}),
            json.dumps({"tool": "nearby_declarations", "arguments": {}}),
            json.dumps(
                {
                    "usage_category": "AUTH_SIGNER_CHECK",
                    "migration_difficulty": "HIGH",
                    "rationale": "Signer recovery.",
                    "migration_guidance": "Replace classical recovery.",
                }
            ),
        ]
    )
    finding = investigate_sink(sink, client, source_text=source)
    assert finding.usage_category.value == "AUTH_SIGNER_CHECK"
    assert finding.line_number == 5
    assert finding.sink_line == source.splitlines()[4]


def test_disallowed_tool_is_rejected(tmp_path: Path) -> None:
    _path, sink, source = _fixture(tmp_path)
    client = ScriptedClient([json.dumps({"tool": "shell", "arguments": {}})])
    with pytest.raises(InvestigationError, match="disallowed tool"):
        investigate_sink(sink, client, source_text=source)


def test_step_limit_stops_without_accepting_invalid_payload(tmp_path: Path) -> None:
    _path, sink, source = _fixture(tmp_path)
    client = ScriptedClient(
        [
            json.dumps({"tool": "enclosing_function", "arguments": {}}),
            json.dumps({"tool": "nearby_declarations", "arguments": {}}),
        ]
    )
    with pytest.raises(InvestigationError, match="stopped after 2 steps"):
        investigate_sink(sink, client, source_text=source, max_steps=2)


def test_investigation_rejects_non_positive_step_limit(tmp_path: Path) -> None:
    _path, sink, source = _fixture(tmp_path)
    with pytest.raises(ValueError, match="max_steps"):
        investigate_sink(sink, ScriptedClient([]), source_text=source, max_steps=0)


def test_investigation_rejects_invalid_payload(tmp_path: Path) -> None:
    _path, sink, source = _fixture(tmp_path)
    client = ScriptedClient([json.dumps({"usage_category": "NOT_A_CATEGORY"})])
    with pytest.raises(InvestigationError, match="invalid classification payload"):
        investigate_sink(sink, client, source_text=source)
