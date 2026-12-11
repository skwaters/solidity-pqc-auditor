"""Classify a sink with a bounded number of read-only context tool calls."""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

from llm.classifier import (
    ClassificationError,
    ClassificationPayload,
    ClassifierConfig,
    LLMCompletionClient,
    ModelRouterConfig,
    SinkMatch,
    describe_classification_task,
    error_feedback,
    load_router_config_from_env,
    merge_sink_with_classification,
    parse_classification_payload,
    select_model,
)
from llm.context_tools import ALLOWED_TOOLS, ContextToolError, execute_context_tool
from scanner.citation_guardrails import validate_finding_against_source
from schemas.audit_schema import CryptographicFinding

DEFAULT_TOOL_CALL_LIMIT = 3


def _parse_model_message(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("model output must be a JSON object")
    return payload


def classify_sink_with_tools(
    sink: SinkMatch,
    client: LLMCompletionClient,
    *,
    source_text: str | None = None,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_tool_calls: int = DEFAULT_TOOL_CALL_LIMIT,
) -> CryptographicFinding:
    """Allow the model to request context tools, then return a cited finding."""
    if max_tool_calls < 0:
        raise ValueError("max_tool_calls must be >= 0")
    cfg = config or ClassifierConfig()
    model = select_model(
        str(sink["matched_pattern"]),
        str(sink["context_window"]),
        router or load_router_config_from_env(cfg),
    )
    observations: list[str] = []
    tool_calls = 0
    last_error: Exception | None = None
    # The answer the model is told about in the next prompt, when it could not be used.
    rejected: Exception | None = None

    for _ in range(max_tool_calls + cfg.max_attempts + 1):
        prompt = (
            describe_classification_task()
            + "Answer with a classification, or first request one read-only tool to see more "
            "of the file.\n"
            'Tool request JSON: {"tool": "enclosing_function"|"nearby_declarations", '
            '"arguments": {}}\n'
            "A tool request holds only those two keys.\n"
            f"file_path: {sink['file_path']}\n"
            f"line_number: {sink['line_number']}\n"
            f"matched_pattern: {sink['matched_pattern']}\n"
            f"context_window:\n{sink['context_window']}\n"
        )
        if observations:
            prompt += "tool_results:\n" + "\n".join(observations) + "\n"
        if rejected is not None:
            prompt += error_feedback(rejected)
        raw = client.complete(prompt, model=model)
        try:
            message = _parse_model_message(raw)
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            last_error = rejected = exc
            continue
        rejected = None

        if "tool" in message:
            tool_calls += 1
            if tool_calls > max_tool_calls:
                raise ClassificationError(f"tool call limit exceeded after {max_tool_calls} calls")
            tool_name = str(message.get("tool", ""))
            arguments = message.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise ClassificationError("tool arguments must be an object")
            try:
                result = execute_context_tool(
                    tool_name,
                    file_path=str(sink["file_path"]),
                    line_number=int(sink["line_number"]),
                    arguments=arguments,
                )
            except ContextToolError as exc:
                raise ClassificationError(str(exc)) from exc
            observations.append(f"{tool_name}: {result}")
            continue

        try:
            classification = ClassificationPayload.model_validate(message)
        except ValidationError as exc:
            last_error = rejected = exc
            continue
        finding = merge_sink_with_classification(sink, classification)
        source = source_text
        if source is None:
            source = PathRead.read(str(sink["file_path"]))
        check = validate_finding_against_source(finding, source)
        if not check.is_valid:
            raise ClassificationError("; ".join(check.errors))
        return finding

    raise ClassificationError(f"failed to classify sink with tools: {last_error}")


class PathRead:
    """Small file reader kept local to tool classification."""

    @staticmethod
    def read(file_path: str) -> str:
        from pathlib import Path

        return Path(file_path).read_text(encoding="utf-8")


def parse_classification_or_tool(raw_text: str) -> ClassificationPayload | dict[str, Any]:
    """Parse either a classification payload or a tool request."""
    message = _parse_model_message(raw_text)
    if "tool" in message:
        return message
    return parse_classification_payload(raw_text)


_ = ALLOWED_TOOLS
