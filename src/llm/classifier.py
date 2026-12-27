"""LLM semantic classifier with complexity-based model routing.

Consumes deterministic scanner sink windows and emits validated
``CryptographicFinding`` / ``AuditReport`` objects. All LLM SDK / HTTP
client usage stays inside ``src/llm/``.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol

from pydantic import ValidationError

from schemas.audit_schema import (
    AuditReport,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    StrictAuditModel,
    UsageCategory,
    settled_difficulty,
    signer_fields,
)

SinkMatch = dict[str, str | int]

_PRECOMPILE_PATTERN = re.compile(r"^0x[0-9a-fA-F]+$")
_ASSEMBLY_HINT = re.compile(r"\bassembly\b|staticcall|delegatecall", re.IGNORECASE)

_SIMPLE_LIBRARY_PATTERNS = frozenset(
    {
        "ecrecover",
        "ECDSA.",
        "SignatureChecker.",
        "SignatureCheckerLib.",
        "P256.",
        "WebAuthn.",
        "FCL_ecdsa.",
        "RSA.",
        "isValidSignature",
        "permit",
        "ERC721.permit",
        "Permit2.",
        "validateUserOp",
        "validatePaymasterUserOp",
        "validateSignatures",
        "verifyNative",
        "verifySolidity",
        "P256.verify",
        "P256.recovery",
    }
)


class ClassificationError(Exception):
    """Raised when the LLM output cannot be validated after retries."""


class ClassificationPayload(StrictAuditModel):
    """Semantic fields the LLM is allowed to produce."""

    usage_category: UsageCategory
    migration_difficulty: MigrationDifficulty
    rationale: str = ""
    migration_guidance: str = ""


class LLMCompletionClient(Protocol):
    """Minimal completion client used by the classifier (mockable in tests)."""

    def complete(self, prompt: str, *, model: str) -> str:
        """Return raw model text for ``prompt`` using ``model``."""


@dataclass(frozen=True)
class ModelRouterConfig:
    """Model ids for fast vs reasoning routes."""

    fast_model: str = "gpt-4o-mini"
    reasoning_model: str = "gpt-4o"


@dataclass(frozen=True)
class ClassifierConfig:
    """Runtime configuration for classification and retries."""

    router: ModelRouterConfig = ModelRouterConfig()
    max_attempts: int = 3
    api_key_env: str = "LLM_API_KEY"
    api_base_env: str = "LLM_API_BASE"
    fast_model_env: str = "LLM_FAST_MODEL"
    reasoning_model_env: str = "LLM_REASONING_MODEL"


def load_router_config_from_env(
    config: ClassifierConfig | None = None,
) -> ModelRouterConfig:
    """Build router model ids from environment overrides when present."""
    cfg = config or ClassifierConfig()
    return ModelRouterConfig(
        fast_model=os.getenv(cfg.fast_model_env, cfg.router.fast_model),
        reasoning_model=os.getenv(cfg.reasoning_model_env, cfg.router.reasoning_model),
    )


def map_matched_pattern_to_primitive(matched_pattern: str) -> PrimitiveType:
    """Map a scanner ``matched_pattern`` label onto ``PrimitiveType``."""
    if matched_pattern == "ecrecover":
        return PrimitiveType.ECRECOVER
    if matched_pattern == "ECDSA.":
        return PrimitiveType.ECDSA
    if matched_pattern in {"SignatureChecker.", "SignatureCheckerLib."}:
        return PrimitiveType.SIGNATURE_CHECKER
    if matched_pattern in {
        "P256.",
        "WebAuthn.",
        "FCL_ecdsa.",
        "verifyNative",
        "verifySolidity",
        "P256.verify",
        "P256.recovery",
    }:
        return PrimitiveType.P256
    if matched_pattern == "RSA.":
        return PrimitiveType.RSA
    if matched_pattern == "isValidSignature":
        return PrimitiveType.ERC1271
    if matched_pattern == "permit":
        return PrimitiveType.ERC2612_PERMIT
    if matched_pattern == "ERC721.permit":
        return PrimitiveType.ERC721_PERMIT
    if matched_pattern == "Permit2.":
        return PrimitiveType.PERMIT2
    if matched_pattern in {"validateUserOp", "validatePaymasterUserOp"}:
        return PrimitiveType.ERC4337_VALIDATION
    if matched_pattern == "validateSignatures":
        return PrimitiveType.ERC4337_AGGREGATOR
    if _PRECOMPILE_PATTERN.fullmatch(matched_pattern):
        return _precompile_hex_to_primitive(matched_pattern)
    raise ValueError(f"unsupported matched_pattern: {matched_pattern!r}")


def _precompile_hex_to_primitive(matched_pattern: str) -> PrimitiveType:
    address = int(matched_pattern, 16)
    if address == 0x100:
        return PrimitiveType.P256
    if address == 0x01:
        return PrimitiveType.ECRECOVER
    if address == 0x05:
        return PrimitiveType.MODEXP_PRECOMPILE
    if address in {0x06, 0x07, 0x08}:
        return PrimitiveType.BN254_PRECOMPILE
    if address in {0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11}:
        return PrimitiveType.BLS12_PRECOMPILE
    raise ValueError(f"unsupported precompile address: {matched_pattern!r}")


def select_model(
    matched_pattern: str,
    context_window: str,
    router: ModelRouterConfig | None = None,
) -> str:
    """Route simple library recovers to the fast model; escalate assembly/precompiles."""
    cfg = router or ModelRouterConfig()
    if _requires_reasoning_model(matched_pattern, context_window):
        return cfg.reasoning_model
    return cfg.fast_model


def _requires_reasoning_model(matched_pattern: str, context_window: str) -> bool:
    if _PRECOMPILE_PATTERN.fullmatch(matched_pattern):
        return True
    if matched_pattern not in _SIMPLE_LIBRARY_PATTERNS:
        return True
    return _ASSEMBLY_HINT.search(context_window) is not None


MAX_ERROR_FEEDBACK_CHARS = 600


def describe_classification_task() -> str:
    """Return what every classification prompt must say: the task, the keys and the values.

    The allowed values are read from the enums. A model that is not shown them answers
    in its own words, and the answer fails validation.
    """
    allowed_usage = ", ".join(member.value for member in UsageCategory)
    allowed_difficulty = ", ".join(member.value for member in MigrationDifficulty)
    return (
        "You are classifying a quantum-vulnerable cryptographic sink in Solidity: code that "
        "depends on a signature scheme or curve operation a large quantum computer would "
        "break.\n"
        "A classification is a JSON object with exactly these keys:\n"
        f"- usage_category: one of [{allowed_usage}]\n"
        f"- migration_difficulty: one of [{allowed_difficulty}], the effort to move this "
        "code to a post-quantum scheme\n"
        "- rationale: one or two sentences on what this code uses the sink for, naming the "
        "function it is in\n"
        "- migration_guidance: one or two sentences on what would have to change here to use "
        "a post-quantum scheme\n"
        "Write each value exactly as listed, in capitals. Do not include extra keys.\n"
    )


def error_feedback(error: BaseException | str) -> str:
    """Return the lines that tell the model its previous answer was not valid."""
    text = str(error)
    if len(text) > MAX_ERROR_FEEDBACK_CHARS:
        text = text[:MAX_ERROR_FEEDBACK_CHARS] + " ..."
    return f"\nThe previous answer was not valid:\n{text}\nReturn corrected JSON only.\n"


def build_classification_prompt(
    sink: SinkMatch,
    *,
    previous_error: str | None = None,
) -> str:
    """Construct a strict JSON-only classification prompt for one sink window."""
    allowed_usage = ", ".join(member.value for member in UsageCategory)
    allowed_difficulty = ", ".join(member.value for member in MigrationDifficulty)
    prompt = f"""You are classifying a quantum-vulnerable cryptographic sink in Solidity.

Return ONLY a JSON object with these keys:
- usage_category: one of [{allowed_usage}]
- migration_difficulty: one of [{allowed_difficulty}]
- rationale: short string
- migration_guidance: short string

Do not invent file paths or line numbers. Do not include extra keys.

file_path: {sink["file_path"]}
line_number: {sink["line_number"]}
matched_pattern: {sink["matched_pattern"]}
sink_line:
{sink["sink_line"]}

context_window:
{sink["context_window"]}
"""
    if previous_error:
        prompt += (
            "\nThe previous JSON was invalid for this schema:\n"
            f"{previous_error}\n"
            "Return corrected JSON only.\n"
        )
    return prompt


def parse_classification_payload(raw_text: str) -> ClassificationPayload:
    """Parse and validate LLM text into ``ClassificationPayload``."""
    payload = _extract_json_object(raw_text)
    return ClassificationPayload.model_validate(payload)


def _extract_json_object(raw_text: str) -> object:
    text = raw_text.strip()
    if text.startswith("```"):
        text = _strip_markdown_fence(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            raise
        return json.loads(match.group(0))


def _strip_markdown_fence(text: str) -> str:
    lines = text.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].startswith("```"):
        lines = lines[:-1]
    return "\n".join(lines).strip()


def merge_sink_with_classification(
    sink: SinkMatch,
    classification: ClassificationPayload,
) -> CryptographicFinding:
    """Combine deterministic scanner fields with LLM semantic fields.

    Where the scanner settles the migration difficulty, by its signer answer or by the
    kind of line where no signer is checked, the finding carries the settled value and
    the model's own is dropped. The same line then has the same difficulty whichever
    model was asked.
    """
    matched_pattern = str(sink["matched_pattern"])
    signer = signer_fields(sink)
    primitive = map_matched_pattern_to_primitive(matched_pattern)
    settled = settled_difficulty(signer["signer_support"], primitive)
    return CryptographicFinding(
        file_path=str(sink["file_path"]),
        line_number=int(sink["line_number"]),
        primitive_type=primitive,
        usage_category=classification.usage_category,
        migration_difficulty=(classification.migration_difficulty if settled is None else settled),
        matched_pattern=matched_pattern,
        sink_line=str(sink["sink_line"]),
        context_window=str(sink["context_window"]),
        rationale=classification.rationale,
        migration_guidance=classification.migration_guidance,
        **signer,
    )


def classify_sink(
    sink: SinkMatch,
    client: LLMCompletionClient,
    *,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
) -> CryptographicFinding:
    """Classify one scanner sink into a validated ``CryptographicFinding``."""
    cfg = config or ClassifierConfig()
    if cfg.max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")
    _validate_sink_match(sink)

    model = select_model(
        str(sink["matched_pattern"]),
        str(sink["context_window"]),
        router or load_router_config_from_env(cfg),
    )
    previous_error: str | None = None
    last_error: Exception | None = None

    for _ in range(cfg.max_attempts):
        prompt = build_classification_prompt(sink, previous_error=previous_error)
        raw = client.complete(prompt, model=model)
        try:
            classification = parse_classification_payload(raw)
            return merge_sink_with_classification(sink, classification)
        except (ValidationError, json.JSONDecodeError, ValueError, TypeError) as exc:
            last_error = exc
            previous_error = str(exc)

    raise ClassificationError(
        f"failed to classify sink after {cfg.max_attempts} attempts: {last_error}"
    ) from last_error


def classify_sinks(
    sinks: list[SinkMatch],
    client: LLMCompletionClient,
    *,
    config: ClassifierConfig | None = None,
    router: ModelRouterConfig | None = None,
    summary: str = "",
) -> AuditReport:
    """Classify many sinks and return a validated ``AuditReport``."""
    findings = [classify_sink(sink, client, config=config, router=router) for sink in sinks]
    return AuditReport(findings=findings, summary=summary)


def _validate_sink_match(sink: SinkMatch) -> None:
    required = (
        "file_path",
        "line_number",
        "matched_pattern",
        "sink_line",
        "context_window",
    )
    missing = [key for key in required if key not in sink]
    if missing:
        raise ValueError(f"sink match missing required keys: {missing}")


@dataclass(frozen=True)
class Completion:
    """One answer from the model, with the token counts the endpoint reported for it."""

    text: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


@dataclass
class OpenAICompatibleClient:
    """Minimal Chat Completions client (OpenAI-compatible HTTP API)."""

    api_key: str
    api_base: str = "https://api.openai.com/v1"
    timeout_seconds: float = 60.0

    @classmethod
    def from_env(cls, config: ClassifierConfig | None = None) -> OpenAICompatibleClient:
        """Construct a client from ``LLM_API_KEY`` / ``LLM_API_BASE``."""
        cfg = config or ClassifierConfig()
        api_key = os.getenv(cfg.api_key_env, "").strip()
        if not api_key:
            raise ClassificationError(f"missing API key in environment variable {cfg.api_key_env}")
        api_base = os.getenv(cfg.api_base_env, cls.api_base).rstrip("/")
        return cls(api_key=api_key, api_base=api_base)

    def complete(self, prompt: str, *, model: str) -> str:
        """Call an OpenAI-compatible chat completions endpoint."""
        return self.complete_with_usage(prompt, model=model).text

    def complete_with_usage(
        self,
        prompt: str,
        *,
        model: str,
        max_output_tokens: int | None = None,
    ) -> Completion:
        """Call the endpoint and return the text with the token counts it reports.

        ``max_output_tokens`` limits the length of the answer when it is given.
        """
        url = f"{self.api_base}/chat/completions"
        fields: dict[str, object] = {
            "model": model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": "Return only valid JSON for the requested schema.",
                },
                {"role": "user", "content": prompt},
            ],
        }
        if max_output_tokens is not None:
            if max_output_tokens < 1:
                raise ValueError("max_output_tokens must be >= 1")
            fields["max_tokens"] = max_output_tokens
        body = json.dumps(fields).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise ClassificationError(f"LLM HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ClassificationError(f"LLM request failed: {exc}") from exc

        try:
            content = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ClassificationError(f"unexpected LLM response shape: {payload!r}") from exc
        if not isinstance(content, str) or not content.strip():
            raise ClassificationError("LLM returned empty content")
        usage = payload.get("usage") if isinstance(payload, dict) else None
        return Completion(
            text=content,
            prompt_tokens=_reported_tokens(usage, "prompt_tokens"),
            completion_tokens=_reported_tokens(usage, "completion_tokens"),
        )


def _reported_tokens(usage: object, key: str) -> int | None:
    """Return a token count the endpoint reported, or ``None`` when it gave none."""
    if not isinstance(usage, dict):
        return None
    value = usage.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value
