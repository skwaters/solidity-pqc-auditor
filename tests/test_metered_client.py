"""The budget a metered run is held to."""

from __future__ import annotations

import json
import random
from typing import Any

import pytest

from llm.classifier import ClassificationError, Completion, OpenAICompatibleClient
from llm.metered import (
    DEFAULT_BUDGET_USD,
    DEFAULT_MAX_OUTPUT_TOKENS,
    MAX_BUDGET_USD,
    MAX_OUTPUT_TOKENS,
    PRICES,
    REQUEST_OVERHEAD_TOKENS,
    BudgetExceededError,
    MeteredClient,
    ModelPrice,
    UnpricedModelError,
    prompt_token_ceiling,
    validate_budget,
)

# One tenth of a cent per token, so sums are exact.
PER_TOKEN = {"m": ModelPrice(input_per_million=1000.0, output_per_million=1000.0)}
# 36 bytes of prompt and the overhead make 100 input tokens.
PROMPT = "x" * (100 - REQUEST_OVERHEAD_TOKENS)


class FakeTransport:
    """Record each call and answer with fixed token counts."""

    def __init__(
        self,
        *,
        prompt_tokens: int | None = 100,
        completion_tokens: int | None = 400,
        error: Exception | None = None,
    ) -> None:
        self.calls: list[tuple[str, str, int | None]] = []
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.error = error

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        self.calls.append((model, prompt, max_output_tokens))
        if self.error is not None:
            raise self.error
        return Completion(
            text="{}", prompt_tokens=self.prompt_tokens, completion_tokens=self.completion_tokens
        )


def _client(transport: FakeTransport, budget: float = 0.5, **kwargs: Any) -> MeteredClient:
    return MeteredClient(transport, budget_usd=budget, prices=dict(PER_TOKEN), **kwargs)


# --- Limits ------------------------------------------------------------------------------


@pytest.mark.parametrize("budget", [0.01, 1, 2.0, MAX_BUDGET_USD])
def test_budget_within_the_limit_is_accepted(budget: float) -> None:
    assert validate_budget(budget) == float(budget)


@pytest.mark.parametrize(
    "budget",
    [0, 0.0, -1, MAX_BUDGET_USD + 0.01, 100, float("nan"), float("inf"), True, "2", None],
)
def test_budget_outside_the_limit_is_refused(budget: Any) -> None:
    with pytest.raises(ValueError, match="budget"):
        validate_budget(budget)
    with pytest.raises(ValueError, match="budget"):
        MeteredClient(FakeTransport(), budget_usd=budget)


def test_default_budget_is_under_the_most_a_run_may_spend() -> None:
    assert 0 < DEFAULT_BUDGET_USD < MAX_BUDGET_USD == 5.0
    assert MeteredClient(FakeTransport()).budget_usd == DEFAULT_BUDGET_USD
    assert MeteredClient(FakeTransport()).max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS


@pytest.mark.parametrize("tokens", [1, DEFAULT_MAX_OUTPUT_TOKENS, MAX_OUTPUT_TOKENS])
def test_output_cap_within_the_limit_is_accepted(tokens: int) -> None:
    assert _client(FakeTransport(), max_output_tokens=tokens).max_output_tokens == tokens


@pytest.mark.parametrize("tokens", [0, -1, MAX_OUTPUT_TOKENS + 1, True, 1.5, "400", None])
def test_output_cap_outside_the_limit_is_refused(tokens: Any) -> None:
    with pytest.raises(ValueError, match="max_output_tokens"):
        _client(FakeTransport(), max_output_tokens=tokens)


# --- Prices ------------------------------------------------------------------------------


def test_recorded_prices_are_the_published_ones() -> None:
    assert PRICES == {
        "gpt-4o-mini": ModelPrice(input_per_million=0.15, output_per_million=0.60),
        "gpt-4o": ModelPrice(input_per_million=2.50, output_per_million=10.00),
    }


def test_price_cost_is_tokens_times_the_rate() -> None:
    price = ModelPrice(input_per_million=2.50, output_per_million=10.00)
    assert price.cost(1_000_000, 0) == pytest.approx(2.50)
    assert price.cost(0, 1_000_000) == pytest.approx(10.00)
    assert price.cost(2_000, 300) == pytest.approx(0.008)
    assert price.cost(0, 0) == 0


@pytest.mark.parametrize(("prompt_tokens", "completion_tokens"), [(-1, 0), (0, -1)])
def test_price_cost_refuses_negative_tokens(prompt_tokens: int, completion_tokens: int) -> None:
    with pytest.raises(ValueError, match="token counts"):
        PER_TOKEN["m"].cost(prompt_tokens, completion_tokens)


@pytest.mark.parametrize(("into", "out"), [(-0.01, 1.0), (1.0, -0.01)])
def test_negative_price_is_refused(into: float, out: float) -> None:
    with pytest.raises(ValueError, match="price"):
        ModelPrice(input_per_million=into, output_per_million=out)


def test_prompt_token_ceiling_counts_every_byte() -> None:
    assert prompt_token_ceiling("") == REQUEST_OVERHEAD_TOKENS
    assert prompt_token_ceiling("abcd") == 4 + REQUEST_OVERHEAD_TOKENS
    # Two bytes each in UTF-8: a token is at least one byte, so bytes bound the tokens.
    assert prompt_token_ceiling("éé") == 4 + REQUEST_OVERHEAD_TOKENS


# --- Calls -------------------------------------------------------------------------------


def test_call_passes_the_prompt_the_model_and_the_output_cap() -> None:
    transport = FakeTransport()
    client = _client(transport, budget=5.0, max_output_tokens=123)
    assert client.complete("hello", model="m") == "{}"
    assert transport.calls == [("m", "hello", 123)]


def test_cost_comes_from_the_reported_tokens() -> None:
    transport = FakeTransport(prompt_tokens=10, completion_tokens=20)
    client = _client(transport, budget=5.0)
    client.complete(PROMPT, model="m")
    client.complete(PROMPT, model="m")
    record = client.usage["m"]
    assert (record.calls, record.prompt_tokens, record.completion_tokens) == (2, 20, 40)
    assert record.cost_usd == pytest.approx(0.06)
    assert client.spent_usd == pytest.approx(0.06)
    assert client.calls == 2


def test_reservation_is_every_prompt_byte_and_the_whole_output_cap() -> None:
    client = _client(FakeTransport())
    assert client.reservation(PROMPT, "m") == pytest.approx(0.5)
    assert client.reservation("", "m") == pytest.approx(
        (REQUEST_OVERHEAD_TOKENS + DEFAULT_MAX_OUTPUT_TOKENS) / 1000
    )


def test_call_that_exactly_fits_the_budget_is_made() -> None:
    transport = FakeTransport()
    client = _client(transport, budget=0.5)
    client.complete(PROMPT, model="m")
    assert len(transport.calls) == 1
    assert client.spent_usd == pytest.approx(0.5)


def test_call_that_could_pass_the_budget_is_not_made() -> None:
    transport = FakeTransport()
    client = _client(transport, budget=0.5)
    client.complete(PROMPT, model="m")
    with pytest.raises(BudgetExceededError, match="budget of 0.50 US dollars reached after 1"):
        client.complete(PROMPT, model="m")
    assert len(transport.calls) == 1
    assert client.calls == 1
    assert client.spent_usd == pytest.approx(0.5)


def test_first_call_is_refused_when_its_reservation_is_over_the_budget() -> None:
    transport = FakeTransport()
    client = _client(transport, budget=0.499)
    with pytest.raises(BudgetExceededError):
        client.complete(PROMPT, model="m")
    assert transport.calls == []
    assert client.usage == {}


def test_one_more_prompt_byte_is_enough_to_refuse_the_call() -> None:
    transport = FakeTransport()
    client = _client(transport, budget=0.5)
    with pytest.raises(BudgetExceededError):
        client.complete(PROMPT + "x", model="m")
    assert transport.calls == []


def test_model_with_no_recorded_price_is_refused_before_any_call() -> None:
    transport = FakeTransport()
    client = _client(transport, budget=5.0)
    with pytest.raises(UnpricedModelError, match="no price is recorded for model 'other'"):
        client.complete(PROMPT, model="other")
    with pytest.raises(UnpricedModelError):
        client.reservation(PROMPT, "other")
    assert transport.calls == []
    assert client.usage == {}


@pytest.mark.parametrize(
    ("prompt_tokens", "completion_tokens"), [(None, None), (None, 5), (5, None)]
)
def test_call_with_no_reported_tokens_is_charged_its_reservation(
    prompt_tokens: int | None, completion_tokens: int | None
) -> None:
    transport = FakeTransport(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)
    client = _client(transport, budget=5.0)
    client.complete(PROMPT, model="m")
    record = client.usage["m"]
    assert record.cost_usd == pytest.approx(0.5)
    assert (record.calls, record.prompt_tokens, record.completion_tokens) == (1, 0, 0)


def test_failed_call_is_counted_and_charged_its_reservation() -> None:
    transport = FakeTransport(error=ClassificationError("LLM HTTP 500"))
    client = _client(transport, budget=1.0)
    with pytest.raises(ClassificationError, match="HTTP 500"):
        client.complete(PROMPT, model="m")
    assert client.calls == 1
    assert client.spent_usd == pytest.approx(0.5)
    with pytest.raises(ClassificationError):
        client.complete(PROMPT, model="m")
    with pytest.raises(BudgetExceededError):
        client.complete(PROMPT, model="m")
    assert len(transport.calls) == 2


def test_endpoint_that_reports_more_than_the_reservation_stops_the_run() -> None:
    transport = FakeTransport(prompt_tokens=10_000, completion_tokens=0)
    client = _client(transport, budget=5.0)
    client.complete(PROMPT, model="m")
    assert client.spent_usd == pytest.approx(10.0)
    with pytest.raises(BudgetExceededError):
        client.complete(PROMPT, model="m")
    assert len(transport.calls) == 1


@pytest.mark.parametrize("seed", range(5))
def test_spend_never_passes_the_budget_when_tokens_are_at_most_bytes(seed: int) -> None:
    rng = random.Random(seed)
    budget = rng.choice([1.1, 2.5, 5.0])
    transport = FakeTransport()
    client = _client(transport, budget=budget)
    made = 0
    with pytest.raises(BudgetExceededError):
        for _ in range(10_000):
            prompt = "p" * rng.randint(0, 600)
            transport.prompt_tokens = rng.randint(0, prompt_token_ceiling(prompt))
            transport.completion_tokens = rng.randint(0, DEFAULT_MAX_OUTPUT_TOKENS)
            client.complete(prompt, model="m")
            made += 1
    assert made >= 1
    assert client.spent_usd <= budget
    assert client.calls == made == len(transport.calls)


def test_usage_is_kept_apart_for_each_model() -> None:
    prices = {**PER_TOKEN, "n": ModelPrice(input_per_million=0.0, output_per_million=0.0)}
    transport = FakeTransport(prompt_tokens=1, completion_tokens=1)
    client = MeteredClient(transport, budget_usd=5.0, prices=prices)
    client.complete("a", model="m")
    client.complete("a", model="n")
    client.complete("a", model="n")
    assert {model: record.calls for model, record in client.usage.items()} == {"m": 1, "n": 2}
    assert client.usage["n"].cost_usd == 0
    assert client.spent_usd == pytest.approx(0.002)


def test_default_prices_are_copied_for_each_client() -> None:
    first = MeteredClient(FakeTransport())
    first.prices["extra"] = PER_TOKEN["m"]
    assert "extra" not in MeteredClient(FakeTransport()).prices
    assert "extra" not in PRICES


# --- The HTTP client reports usage ---------------------------------------------------------


class _Response:
    def __init__(self, payload: object) -> None:
        self.payload = payload

    def read(self) -> bytes:
        return json.dumps(self.payload).encode("utf-8")

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _answer(usage: object = None) -> dict[str, object]:
    payload: dict[str, object] = {"choices": [{"message": {"content": '{"ok": true}'}}]}
    if usage is not None:
        payload["usage"] = usage
    return payload


def _patched(monkeypatch: pytest.MonkeyPatch, payload: object) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    def _urlopen(request: Any, timeout: float = 0.0) -> _Response:
        sent.append(json.loads(request.data.decode("utf-8")))
        return _Response(payload)

    monkeypatch.setattr("llm.classifier.urllib.request.urlopen", _urlopen)
    return sent


def test_http_client_sends_the_output_cap_and_reads_the_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _patched(monkeypatch, _answer({"prompt_tokens": 12, "completion_tokens": 7}))
    client = OpenAICompatibleClient(api_key="test-key", api_base="https://example.test/v1")
    completion = client.complete_with_usage("prompt", model="m", max_output_tokens=400)
    assert completion == Completion(text='{"ok": true}', prompt_tokens=12, completion_tokens=7)
    assert sent[0]["max_tokens"] == 400
    assert sent[0]["model"] == "m"
    assert sent[0]["temperature"] == 0


def test_http_client_sends_no_output_cap_unless_one_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _patched(monkeypatch, _answer())
    client = OpenAICompatibleClient(api_key="test-key", api_base="https://example.test/v1")
    assert client.complete("prompt", model="m") == '{"ok": true}'
    assert client.complete_with_usage("prompt", model="m").text == '{"ok": true}'
    assert all("max_tokens" not in body for body in sent)


@pytest.mark.parametrize(
    "usage",
    [
        None,
        "many",
        [],
        {},
        {"prompt_tokens": "12", "completion_tokens": 7.5},
        {"prompt_tokens": -1, "completion_tokens": True},
        {"prompt_tokens": None, "completion_tokens": None},
    ],
)
def test_http_client_reports_no_count_for_usage_it_cannot_read(
    monkeypatch: pytest.MonkeyPatch, usage: object
) -> None:
    _patched(monkeypatch, _answer(usage))
    client = OpenAICompatibleClient(api_key="test-key", api_base="https://example.test/v1")
    completion = client.complete_with_usage("prompt", model="m", max_output_tokens=10)
    assert (completion.prompt_tokens, completion.completion_tokens) == (None, None)


@pytest.mark.parametrize("tokens", [0, -5])
def test_http_client_refuses_an_output_cap_below_one(
    monkeypatch: pytest.MonkeyPatch, tokens: int
) -> None:
    sent = _patched(monkeypatch, _answer())
    client = OpenAICompatibleClient(api_key="test-key", api_base="https://example.test/v1")
    with pytest.raises(ValueError, match="max_output_tokens"):
        client.complete_with_usage("prompt", model="m", max_output_tokens=tokens)
    assert sent == []
