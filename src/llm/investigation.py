"""Bounded investigation loop for ambiguous sink findings."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from llm.classifier import (
    ClassificationError,
    ClassificationPayload,
    ClassifierConfig,
    LLMCompletionClient,
    ModelRouterConfig,
    SinkMatch,
    describe_classification_task,
    load_router_config_from_env,
    merge_sink_with_classification,
    select_model,
)
from llm.context_tools import ALLOWED_TOOLS, ContextToolError, execute_context_tool
from scanner.citation_guardrails import validate_finding_against_source
from schemas.audit_schema import (
    CryptographicFinding,
    MigrationDifficulty,
    UsageCategory,
    signer_fields,
)

DEFAULT_MAX_STEPS = 4


class InvestigationError(ClassificationError):
    """Raised when a bounded investigation cannot finish with a valid payload."""


def investigate_sink(
    sink: SinkMatch,
    client: LLMCompletionClient,
    *,
    source_text: str | None = None,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
) -> CryptographicFinding:
    """Run a bounded tool loop and return a citation-checked finding."""
    if max_steps < 1:
        raise ValueError("max_steps must be >= 1")
    cfg = config or ClassifierConfig()
    model = select_model(
        str(sink["matched_pattern"]),
        str(sink["context_window"]),
        router or load_router_config_from_env(cfg),
    )
    observations: list[str] = []
    source = source_text
    if source is None:
        source = Path(str(sink["file_path"])).read_text(encoding="utf-8")

    for step in range(max_steps):
        prompt = (
            describe_classification_task()
            + "Investigate the sink. Request an allowed tool or return a classification.\n"
            'Tool request JSON: {"tool": "<name>", "arguments": {}}\n'
            f"step: {step + 1}/{max_steps}\n"
            f"allowed_tools: {', '.join(sorted(ALLOWED_TOOLS))}\n"
            f"context_window:\n{sink['context_window']}\n"
        )
        if observations:
            prompt += "observations:\n" + "\n".join(observations) + "\n"
        raw = client.complete(prompt, model=model)
        try:
            message = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise InvestigationError(f"investigation returned invalid JSON: {exc}") from exc
        if not isinstance(message, dict):
            raise InvestigationError("investigation output must be a JSON object")

        if "tool" in message:
            tool_name = str(message.get("tool", ""))
            if tool_name not in ALLOWED_TOOLS:
                raise InvestigationError(f"disallowed tool: {tool_name}")
            arguments = message.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise InvestigationError("tool arguments must be an object")
            try:
                result = execute_context_tool(
                    tool_name,
                    file_path=str(sink["file_path"]),
                    line_number=int(sink["line_number"]),
                    arguments=arguments,
                )
            except ContextToolError as exc:
                raise InvestigationError(str(exc)) from exc
            observations.append(f"{tool_name}: {result}")
            continue

        try:
            classification = ClassificationPayload.model_validate(message)
        except ValidationError as exc:
            raise InvestigationError(f"invalid classification payload: {exc}") from exc
        finding = merge_sink_with_classification(sink, classification)
        check = validate_finding_against_source(finding, source)
        if not check.is_valid:
            raise InvestigationError("; ".join(check.errors))
        return finding

    raise InvestigationError(
        f"investigation stopped after {max_steps} steps without a valid payload"
    )


def unclassified_finding(sink: SinkMatch) -> CryptographicFinding:
    """Return a scan-only shaped finding when investigation cannot classify."""
    from llm.classifier import map_matched_pattern_to_primitive

    return CryptographicFinding(
        file_path=str(sink["file_path"]),
        line_number=int(sink["line_number"]),
        primitive_type=map_matched_pattern_to_primitive(str(sink["matched_pattern"])),
        usage_category=UsageCategory.OTHER,
        migration_difficulty=MigrationDifficulty.UNKNOWN,
        matched_pattern=str(sink["matched_pattern"]),
        sink_line=str(sink["sink_line"]),
        context_window=str(sink["context_window"]),
        **signer_fields(sink),
    )
