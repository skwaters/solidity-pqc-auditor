"""Optional live LLM evaluation for golden-dataset classification.

Default execution uses a mocked client and never opens a network connection.
Live model calls require ``PQC_LIVE_LLM_EVAL=1`` and a real ``LLM_API_KEY``.

A prompt names a fixture by a path relative to the repository, never by its path on
this machine, and a live run refuses a prompt that names a local directory.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from llm.classifier import (
    ClassificationError,
    LLMCompletionClient,
    OpenAICompatibleClient,
    SinkMatch,
    build_classification_prompt,
    select_model,
)
from llm.corpus_classifier import LocalPathError, local_directories
from llm.guarded_classifier import classify_sink_with_guardrails
from scanner.citation_guardrails import (
    CitationGuardrailError,
    validate_finding_against_source,
)
from scanner.sink_scanner import scan_solidity_file

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "evals" / "golden_dataset"
LIVE_FLAG = "PQC_LIVE_LLM_EVAL"
PLACEHOLDER_API_KEY = "your_key_here"

FAST_INPUT_USD_PER_MILLION = 0.15
FAST_OUTPUT_USD_PER_MILLION = 0.60
REASONING_INPUT_USD_PER_MILLION = 2.50
REASONING_OUTPUT_USD_PER_MILLION = 10.00
ASSUMED_OUTPUT_TOKENS = 200
MAX_CLASSIFY_ATTEMPTS = 3
MAX_CITATION_ATTEMPTS = 3


class LiveEvalError(Exception):
    """Raised when a live evaluation cannot start."""


@dataclass(frozen=True)
class LiveEvalEstimate:
    """Budget estimate for one golden classification pass."""

    sink_count: int
    fast_calls: int
    reasoning_calls: int
    estimated_input_tokens: int
    estimated_output_tokens: int
    one_pass_usd: float
    retry_ceiling_calls: int
    retry_ceiling_usd: float

    def as_dict(self) -> dict[str, int | float]:
        return {
            "sink_count": self.sink_count,
            "fast_calls": self.fast_calls,
            "reasoning_calls": self.reasoning_calls,
            "estimated_input_tokens": self.estimated_input_tokens,
            "estimated_output_tokens": self.estimated_output_tokens,
            "one_pass_usd": self.one_pass_usd,
            "retry_ceiling_calls": self.retry_ceiling_calls,
            "retry_ceiling_usd": self.retry_ceiling_usd,
        }


@dataclass(frozen=True)
class LiveEvalResult:
    """Scores from one classification evaluation pass."""

    sink_count: int
    classified_count: int
    schema_valid_count: int
    citation_valid_count: int
    failed_count: int
    live: bool

    @property
    def schema_valid_rate(self) -> float:
        if self.sink_count == 0:
            return 1.0
        return self.schema_valid_count / self.sink_count

    @property
    def citation_valid_rate(self) -> float:
        if self.sink_count == 0:
            return 1.0
        return self.citation_valid_count / self.sink_count

    def as_dict(self) -> dict[str, int | float | bool]:
        return {
            "sink_count": self.sink_count,
            "classified_count": self.classified_count,
            "schema_valid_count": self.schema_valid_count,
            "citation_valid_count": self.citation_valid_count,
            "failed_count": self.failed_count,
            "schema_valid_rate": self.schema_valid_rate,
            "citation_valid_rate": self.citation_valid_rate,
            "live": self.live,
        }


class MockClassificationClient:
    """Deterministic client that returns schema-valid classification JSON."""

    def __init__(self, payload: dict[str, str] | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.payload = payload or {
            "usage_category": "AUTH_SIGNER_CHECK",
            "migration_difficulty": "HIGH",
            "rationale": "Signature verification uses a quantum-vulnerable primitive.",
            "migration_guidance": "Plan a post-quantum signature migration.",
        }

    def complete(self, prompt: str, *, model: str) -> str:
        self.calls.append((model, prompt))
        return json.dumps(self.payload)


def _env_map(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def live_eval_requested(env: Mapping[str, str] | None = None) -> bool:
    """Return True only when the explicit live-eval flag is set to 1."""
    return _env_map(env).get(LIVE_FLAG, "").strip() == "1"


def require_live_eval_ready(env: Mapping[str, str] | None = None) -> None:
    """Refuse live calls unless the flag is set and credentials are present."""
    values = _env_map(env)
    if values.get(LIVE_FLAG, "").strip() != "1":
        raise LiveEvalError("live LLM evaluation requires PQC_LIVE_LLM_EVAL=1")
    api_key = values.get("LLM_API_KEY", "").strip()
    if not api_key or api_key == PLACEHOLDER_API_KEY:
        raise LiveEvalError("missing API key in environment variable LLM_API_KEY")


def prompt_path(path: Path, dataset_dir: Path, *, root: Path = ROOT) -> str:
    """Return the name a prompt gives a fixture: never a path of this machine.

    A fixture inside ``root`` is named relative to it. Any other fixture is named
    relative to its dataset directory.
    """
    resolved = path.resolve()
    for base in (root.resolve(), dataset_dir.resolve()):
        try:
            return resolved.relative_to(base).as_posix()
        except ValueError:
            continue
    return path.name


@dataclass(frozen=True)
class GoldenFile:
    """One fixture: where it is read from, and its sinks as a prompt names them."""

    source_path: Path
    sinks: tuple[SinkMatch, ...]


def golden_files(dataset_dir: Path = DEFAULT_DATASET) -> list[GoldenFile]:
    """Scan the golden fixtures, naming each sink's file by its prompt path."""
    files: list[GoldenFile] = []
    for path in sorted(dataset_dir.glob("*.sol")):
        name = prompt_path(path, dataset_dir)
        sinks = tuple({**found, "file_path": name} for found in scan_solidity_file(str(path)))
        files.append(GoldenFile(source_path=path, sinks=sinks))
    return files


def iter_golden_sinks(dataset_dir: Path = DEFAULT_DATASET) -> list[SinkMatch]:
    """Scan golden Solidity fixtures and return deterministic sink matches."""
    return [sink for file in golden_files(dataset_dir) for sink in file.sinks]


@dataclass
class PathGuardClient:
    """Refuse to send a prompt that names a directory of this machine."""

    client: LLMCompletionClient
    forbidden: tuple[str, ...] = field(default_factory=lambda: local_directories(ROOT))

    def complete(self, prompt: str, *, model: str) -> str:
        """Send the prompt on, unless it holds a forbidden directory.

        Raises:
            LocalPathError: The prompt names a directory of this machine.
        """
        for directory in self.forbidden:
            if directory and directory in prompt:
                raise LocalPathError("a prompt names a directory of this machine")
        return self.client.complete(prompt, model=model)


def _estimate_tokens(prompt: str) -> int:
    return max(1, (len(prompt) + 80) // 4)


def estimate_live_eval_cost(
    dataset_dir: Path = DEFAULT_DATASET,
) -> LiveEvalEstimate:
    """Estimate request count and USD cost before any live model call."""
    sinks = iter_golden_sinks(dataset_dir)
    fast_calls = 0
    reasoning_calls = 0
    fast_input = 0
    reasoning_input = 0
    for sink in sinks:
        prompt = build_classification_prompt(sink)
        tokens = _estimate_tokens(prompt)
        model = select_model(str(sink["matched_pattern"]), str(sink["context_window"]))
        if model == "gpt-4o":
            reasoning_calls += 1
            reasoning_input += tokens
        else:
            fast_calls += 1
            fast_input += tokens
    output_tokens = len(sinks) * ASSUMED_OUTPUT_TOKENS
    one_pass = (
        (fast_input * FAST_INPUT_USD_PER_MILLION)
        + (fast_calls * ASSUMED_OUTPUT_TOKENS * FAST_OUTPUT_USD_PER_MILLION)
        + (reasoning_input * REASONING_INPUT_USD_PER_MILLION)
        + (reasoning_calls * ASSUMED_OUTPUT_TOKENS * REASONING_OUTPUT_USD_PER_MILLION)
    ) / 1_000_000
    retry_multiplier = MAX_CLASSIFY_ATTEMPTS * MAX_CITATION_ATTEMPTS
    return LiveEvalEstimate(
        sink_count=len(sinks),
        fast_calls=fast_calls,
        reasoning_calls=reasoning_calls,
        estimated_input_tokens=fast_input + reasoning_input,
        estimated_output_tokens=output_tokens,
        one_pass_usd=one_pass,
        retry_ceiling_calls=len(sinks) * retry_multiplier,
        retry_ceiling_usd=one_pass * retry_multiplier,
    )


def run_classification_eval(
    client: LLMCompletionClient,
    *,
    dataset_dir: Path = DEFAULT_DATASET,
    live: bool = False,
) -> LiveEvalResult:
    """Classify golden sinks and score schema and citation validity.

    Raises:
        LocalPathError: A guarded client refused a prompt. The run stops there.
    """
    sink_count = 0
    classified = 0
    schema_valid = 0
    citation_valid = 0
    failed = 0
    for file in golden_files(dataset_dir):
        source = _read_source(file.source_path)
        for sink in file.sinks:
            sink_count += 1
            try:
                finding = classify_sink_with_guardrails(sink, client, source_text=source)
            except (ClassificationError, CitationGuardrailError, OSError, ValueError):
                failed += 1
                continue
            classified += 1
            schema_valid += 1
            if source and validate_finding_against_source(finding, source).is_valid:
                citation_valid += 1
    return LiveEvalResult(
        sink_count=sink_count,
        classified_count=classified,
        schema_valid_count=schema_valid,
        citation_valid_count=citation_valid,
        failed_count=failed,
        live=live,
    )


def _read_source(path: Path) -> str:
    """Return the text of a fixture, or nothing when it cannot be read."""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def run_mocked_eval(dataset_dir: Path = DEFAULT_DATASET) -> LiveEvalResult:
    """Score classification with a mocked client and no network access."""
    return run_classification_eval(MockClassificationClient(), dataset_dir=dataset_dir, live=False)


def run_live_eval(
    *,
    dataset_dir: Path = DEFAULT_DATASET,
    env: Mapping[str, str] | None = None,
    client: LLMCompletionClient | None = None,
) -> LiveEvalResult:
    """Run live classification only after the flag and credentials are present.

    Every prompt goes through a guard, whichever client sends it.

    Raises:
        LiveEvalError: The flag or the credentials are missing.
        LocalPathError: A prompt names a directory of this machine. Nothing more is sent.
    """
    require_live_eval_ready(env)
    live_client = client if client is not None else OpenAICompatibleClient.from_env()
    return run_classification_eval(PathGuardClient(live_client), dataset_dir=dataset_dir, live=True)


def estimate_as_json(estimate: LiveEvalEstimate) -> str:
    """Serialize an estimate for CLI output."""
    payload: dict[str, Any] = estimate.as_dict()
    return json.dumps(payload, indent=2)
