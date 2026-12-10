"""LLM integration for semantic classification of cryptographic sinks."""

from llm.classifier import (
    ClassificationError,
    ClassificationPayload,
    ClassifierConfig,
    LLMCompletionClient,
    ModelRouterConfig,
    OpenAICompatibleClient,
    classify_sink,
    classify_sinks,
    load_router_config_from_env,
    map_matched_pattern_to_primitive,
    select_model,
)

__all__ = [
    "ClassificationError",
    "ClassificationPayload",
    "ClassifierConfig",
    "LLMCompletionClient",
    "ModelRouterConfig",
    "OpenAICompatibleClient",
    "classify_sink",
    "classify_sinks",
    "load_router_config_from_env",
    "map_matched_pattern_to_primitive",
    "select_model",
]
