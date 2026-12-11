"""A completion client that counts what a run costs and stops at a budget.

Before each call the worst cost of that call is reserved: every byte of the prompt
counted as one input token, plus the full output cap. A call whose reservation would
take the run past its budget is not made. After the call the cost is taken from the
token counts the endpoint reports, or from the reservation when it reports none.

A token is at least one byte, so the reservation is an upper bound on the real cost
of the call at the recorded prices.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from llm.classifier import Completion

MAX_BUDGET_USD = 5.0
DEFAULT_BUDGET_USD = 2.0
DEFAULT_MAX_OUTPUT_TOKENS = 400
MAX_OUTPUT_TOKENS = 4_000
# Tokens the endpoint adds around the prompt: the system line and message framing.
REQUEST_OVERHEAD_TOKENS = 64
_TOKENS_PER_MILLION = 1_000_000


class BudgetExceededError(Exception):
    """Raised before a call that could take the run past its budget."""


class UnpricedModelError(Exception):
    """Raised for a model with no recorded price, because its cost cannot be bounded."""


@dataclass(frozen=True)
class ModelPrice:
    """US dollars per million tokens."""

    input_per_million: float
    output_per_million: float

    def __post_init__(self) -> None:
        if self.input_per_million < 0 or self.output_per_million < 0:
            raise ValueError("a price must not be negative")

    def cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        """Return the cost in US dollars of the given token counts."""
        if prompt_tokens < 0 or completion_tokens < 0:
            raise ValueError("token counts must not be negative")
        return (
            prompt_tokens * self.input_per_million + completion_tokens * self.output_per_million
        ) / _TOKENS_PER_MILLION


# Published prices on the day the stored findings were classified (2026-12-11).
PRICES: dict[str, ModelPrice] = {
    "gpt-4o-mini": ModelPrice(input_per_million=0.15, output_per_million=0.60),
    "gpt-4o": ModelPrice(input_per_million=2.50, output_per_million=10.00),
}


class CompletionTransport(Protocol):
    """What sends one prompt to a model and reports the tokens it used."""

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        """Return the answer to ``prompt`` from ``model``."""


@dataclass
class ModelUsage:
    """Calls made to one model and what they used."""

    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0


def validate_budget(budget_usd: float) -> float:
    """Return a budget above zero and at most ``MAX_BUDGET_USD``, or raise ``ValueError``."""
    if isinstance(budget_usd, bool) or not isinstance(budget_usd, (int, float)):
        raise ValueError("budget must be a number of US dollars")
    if not 0 < budget_usd <= MAX_BUDGET_USD:  # also refuses NaN
        raise ValueError(f"budget must be above 0 and at most {MAX_BUDGET_USD:.2f} US dollars")
    return float(budget_usd)


def prompt_token_ceiling(prompt: str) -> int:
    """Return a number of input tokens the prompt cannot exceed."""
    return len(prompt.encode("utf-8")) + REQUEST_OVERHEAD_TOKENS


@dataclass
class MeteredClient:
    """Send prompts through ``transport`` until the budget is reached."""

    transport: CompletionTransport
    budget_usd: float = DEFAULT_BUDGET_USD
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS
    prices: dict[str, ModelPrice] = field(default_factory=lambda: dict(PRICES))
    usage: dict[str, ModelUsage] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.budget_usd = validate_budget(self.budget_usd)
        if isinstance(self.max_output_tokens, bool) or not isinstance(self.max_output_tokens, int):
            raise ValueError("max_output_tokens must be a whole number")
        if not 1 <= self.max_output_tokens <= MAX_OUTPUT_TOKENS:
            raise ValueError(f"max_output_tokens must be from 1 to {MAX_OUTPUT_TOKENS}")

    @property
    def spent_usd(self) -> float:
        """What the calls so far have cost."""
        return sum(record.cost_usd for record in self.usage.values())

    @property
    def calls(self) -> int:
        """How many calls have been made."""
        return sum(record.calls for record in self.usage.values())

    def price_of(self, model: str) -> ModelPrice:
        """Return the recorded price of ``model``.

        Raises:
            UnpricedModelError: No price is recorded for the model.
        """
        price = self.prices.get(model)
        if price is None:
            raise UnpricedModelError(f"no price is recorded for model {model!r}")
        return price

    def reservation(self, prompt: str, model: str) -> float:
        """Return the most one call with this prompt can cost."""
        return self.price_of(model).cost(prompt_token_ceiling(prompt), self.max_output_tokens)

    def complete(self, prompt: str, *, model: str) -> str:
        """Return the model's answer, or refuse the call when it could pass the budget.

        Raises:
            BudgetExceededError: The reservation for this call does not fit in what is left.
            UnpricedModelError: No price is recorded for the model.
        """
        price = self.price_of(model)
        reserved = self.reservation(prompt, model)
        if self.spent_usd + reserved > self.budget_usd:
            raise BudgetExceededError(
                f"budget of {self.budget_usd:.2f} US dollars reached after {self.calls} calls "
                f"and {self.spent_usd:.4f} US dollars"
            )
        record = self.usage.setdefault(model, ModelUsage())
        # Count the call before it is made: a call that fails may still be charged.
        record.calls += 1
        try:
            completion = self.transport.complete_with_usage(
                prompt, model=model, max_output_tokens=self.max_output_tokens
            )
        except BaseException:
            record.cost_usd += reserved
            raise
        if completion.prompt_tokens is None or completion.completion_tokens is None:
            record.cost_usd += reserved
            return completion.text
        record.prompt_tokens += completion.prompt_tokens
        record.completion_tokens += completion.completion_tokens
        record.cost_usd += price.cost(completion.prompt_tokens, completion.completion_tokens)
        return completion.text
