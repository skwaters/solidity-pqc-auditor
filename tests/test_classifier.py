"""Unit tests for LLM classifier routing, validation, and retries."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from llm.classifier import (
    ClassificationError,
    ClassificationPayload,
    ClassifierConfig,
    ModelRouterConfig,
    OpenAICompatibleClient,
    build_classification_prompt,
    classify_sink,
    classify_sinks,
    map_matched_pattern_to_primitive,
    merge_sink_with_classification,
    parse_classification_payload,
    select_model,
)
from schemas.audit_schema import (
    MigrationDifficulty,
    PrimitiveType,
    UsageCategory,
)


def _sink(**overrides: str | int) -> dict[str, str | int]:
    payload: dict[str, str | int] = {
        "file_path": "contracts/Auth.sol",
        "line_number": 42,
        "matched_pattern": "ecrecover",
        "sink_line": "return ecrecover(hash, v, r, s);",
        "context_window": "function verify() {\n    return ecrecover(hash, v, r, s);\n}\n",
    }
    payload.update(overrides)
    return payload


def _valid_llm_json(**overrides: object) -> str:
    payload: dict[str, object] = {
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "rationale": "Recovers an EOA signer.",
        "migration_guidance": "Migrate to a PQ-safe verifier.",
    }
    payload.update(overrides)
    return json.dumps(payload)


class ScriptedClient:
    """Deterministic mock LLM client for unit tests."""

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.calls.append((model, prompt))
        if not self.responses:
            raise AssertionError("ScriptedClient has no responses left")
        return self.responses.pop(0)


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("ecrecover", PrimitiveType.ECRECOVER),
        ("ECDSA.", PrimitiveType.ECDSA),
        ("SignatureChecker.", PrimitiveType.SIGNATURE_CHECKER),
        ("P256.", PrimitiveType.P256),
        ("verifyNative", PrimitiveType.P256),
        ("verifySolidity", PrimitiveType.P256),
        ("P256.verify", PrimitiveType.P256),
        ("P256.recovery", PrimitiveType.P256),
        ("0x100", PrimitiveType.P256),
        ("0x0100", PrimitiveType.P256),
        ("RSA.", PrimitiveType.RSA),
        ("0x01", PrimitiveType.ECRECOVER),
        ("0x05", PrimitiveType.MODEXP_PRECOMPILE),
        ("0x08", PrimitiveType.BN254_PRECOMPILE),
        ("0x0b", PrimitiveType.BLS12_PRECOMPILE),
        ("0x0000000000000000000000000000000000000008", PrimitiveType.BN254_PRECOMPILE),
    ],
)
def test_map_matched_pattern_to_primitive(pattern: str, expected: PrimitiveType) -> None:
    assert map_matched_pattern_to_primitive(pattern) is expected


def test_map_unknown_pattern_raises() -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        map_matched_pattern_to_primitive("not-a-sink")


@pytest.mark.parametrize(
    ("pattern", "context", "expected_model"),
    [
        ("ecrecover", "return ecrecover(hash, v, r, s);", "fast-model"),
        ("ECDSA.", "return ECDSA.recover(digest, signature);", "fast-model"),
        ("SignatureChecker.", "SignatureChecker.isValid(...);", "fast-model"),
        ("0x08", "success := staticcall(gas(), 0x08, 0, 0, 0, 0)", "reason-model"),
        (
            "ecrecover",
            "assembly {\n let ok := staticcall(gas(), 0x01, 0, 0, 0, 0)\n }",
            "reason-model",
        ),
    ],
)
def test_select_model_routing(pattern: str, context: str, expected_model: str) -> None:
    router = ModelRouterConfig(fast_model="fast-model", reasoning_model="reason-model")
    assert select_model(pattern, context, router) == expected_model


def test_parse_classification_payload_accepts_json() -> None:
    payload = parse_classification_payload(_valid_llm_json())
    assert payload.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert payload.migration_difficulty is MigrationDifficulty.MEDIUM


def test_parse_classification_payload_strips_markdown_fence() -> None:
    fenced = "```json\n" + _valid_llm_json() + "\n```"
    payload = parse_classification_payload(fenced)
    assert payload.usage_category is UsageCategory.AUTH_SIGNER_CHECK


def test_parse_classification_payload_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        parse_classification_payload(_valid_llm_json(confidence=0.9))


def test_parse_classification_payload_rejects_invalid_enum() -> None:
    with pytest.raises(ValidationError):
        parse_classification_payload(_valid_llm_json(usage_category="NOT_REAL"))


def test_merge_keeps_deterministic_scanner_fields() -> None:
    classification = ClassificationPayload.model_validate(json.loads(_valid_llm_json()))
    finding = merge_sink_with_classification(_sink(), classification)
    assert finding.file_path == "contracts/Auth.sol"
    assert finding.line_number == 42
    assert finding.matched_pattern == "ecrecover"
    assert finding.primitive_type is PrimitiveType.ECRECOVER
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK


def test_classify_sink_uses_fast_model_for_ecrecover() -> None:
    client = ScriptedClient([_valid_llm_json()])
    router = ModelRouterConfig(fast_model="fast-model", reasoning_model="reason-model")
    finding = classify_sink(_sink(), client, router=router)
    assert client.calls[0][0] == "fast-model"
    assert finding.primitive_type is PrimitiveType.ECRECOVER


def test_classify_sink_uses_reasoning_model_for_precompile() -> None:
    client = ScriptedClient(
        [
            _valid_llm_json(
                usage_category="ZK_PROOF_VERIFICATION",
                migration_difficulty="HIGH",
            )
        ]
    )
    router = ModelRouterConfig(fast_model="fast-model", reasoning_model="reason-model")
    sink = _sink(
        matched_pattern="0x08",
        sink_line="success := staticcall(gas(), 0x08, 0x00, 0xc0, 0x00, 0x20)",
        context_window="assembly { success := staticcall(gas(), 0x08, 0x00, 0xc0, 0x00, 0x20) }",
    )
    finding = classify_sink(sink, client, router=router)
    assert client.calls[0][0] == "reason-model"
    assert finding.primitive_type is PrimitiveType.BN254_PRECOMPILE
    assert finding.usage_category is UsageCategory.ZK_PROOF_VERIFICATION


def test_classify_sink_retries_then_succeeds_on_valid_json() -> None:
    client = ScriptedClient(
        [
            '{"usage_category":"AUTH_SIGNER_CHECK"}',  # missing fields
            _valid_llm_json(),
        ]
    )
    finding = classify_sink(
        _sink(),
        client,
        config=ClassifierConfig(max_attempts=3),
        router=ModelRouterConfig(fast_model="fast", reasoning_model="reason"),
    )
    assert len(client.calls) == 2
    assert finding.rationale == "Recovers an EOA signer."
    assert "invalid" in client.calls[1][1].lower() or "schema" in client.calls[1][1].lower()


def test_classify_sink_raises_after_exhausted_retries() -> None:
    client = ScriptedClient(["not-json", "still-not-json", "{}"])
    with pytest.raises(ClassificationError, match="failed to classify"):
        classify_sink(
            _sink(),
            client,
            config=ClassifierConfig(max_attempts=3),
            router=ModelRouterConfig(fast_model="fast", reasoning_model="reason"),
        )
    assert len(client.calls) == 3


def test_classify_sink_rejects_max_attempts_less_than_one() -> None:
    client = ScriptedClient([_valid_llm_json()])
    with pytest.raises(ValueError, match="max_attempts"):
        classify_sink(
            _sink(),
            client,
            config=ClassifierConfig(max_attempts=0),
        )


def test_classify_sink_requires_sink_keys() -> None:
    client = ScriptedClient([_valid_llm_json()])
    with pytest.raises(ValueError, match="missing required keys"):
        classify_sink({"file_path": "x.sol"}, client)  # type: ignore[arg-type]


def test_classify_sinks_builds_audit_report() -> None:
    client = ScriptedClient(
        [
            _valid_llm_json(),
            _valid_llm_json(
                usage_category="ZK_PROOF_VERIFICATION",
                migration_difficulty="HIGH",
            ),
        ]
    )
    router = ModelRouterConfig(fast_model="fast", reasoning_model="reason")
    report = classify_sinks(
        [
            _sink(),
            _sink(
                line_number=99,
                matched_pattern="0x08",
                sink_line="staticcall(gas(), 0x08, 0, 0, 0, 0)",
                context_window="assembly { staticcall(gas(), 0x08, 0, 0, 0, 0) }",
            ),
        ],
        client,
        router=router,
        summary="two findings",
    )
    assert report.finding_count == 2
    assert report.summary == "two findings"
    assert client.calls[0][0] == "fast"
    assert client.calls[1][0] == "reason"


def test_build_classification_prompt_includes_sink_and_enums() -> None:
    prompt = build_classification_prompt(_sink())
    assert "AUTH_SIGNER_CHECK" in prompt
    assert "ecrecover" in prompt
    assert "contracts/Auth.sol" in prompt


def test_classification_payload_json_round_trip() -> None:
    original = ClassificationPayload.model_validate(json.loads(_valid_llm_json()))
    restored = ClassificationPayload.model_validate_json(original.model_dump_json())
    assert restored == original


def test_openai_client_from_env_requires_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    with pytest.raises(ClassificationError, match="missing API key"):
        OpenAICompatibleClient.from_env()


def test_openai_client_complete_parses_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeResponse:
        def read(self) -> bytes:
            return json.dumps({"choices": [{"message": {"content": _valid_llm_json()}}]}).encode(
                "utf-8"
            )

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_urlopen(request: Any, timeout: float = 0.0) -> _FakeResponse:
        assert "Authorization" in request.headers
        assert request.get_method() == "POST"
        return _FakeResponse()

    monkeypatch.setattr("llm.classifier.urllib.request.urlopen", _fake_urlopen)
    client = OpenAICompatibleClient(api_key="test-key", api_base="https://example.test/v1")
    content = client.complete("prompt", model="fast-model")
    assert "AUTH_SIGNER_CHECK" in content


def test_llm_module_is_allowed_to_exist_without_scanner_imports() -> None:
    import llm.classifier as classifier_module

    source = open(classifier_module.__file__, encoding="utf-8").read()
    assert "from scanner" not in source
    assert "import scanner" not in source
