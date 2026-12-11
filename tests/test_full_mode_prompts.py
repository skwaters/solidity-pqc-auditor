"""Full-mode prompts must tell the model what a valid answer is.

Regression for issue #112: the tool-loop and investigation prompts did not list the
allowed values, so a live model answered in its own words ("signature verification",
"low") and every answer failed validation. The fake models here behave like a live
one: they give a valid answer only when the prompt shows them how.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from llm.classifier import (
    MAX_ERROR_FEEDBACK_CHARS,
    ClassificationError,
    ClassifierConfig,
    describe_classification_task,
    error_feedback,
)
from llm.full_classifier import classify_sink_for_full_mode
from llm.investigation import InvestigationError, investigate_sink
from llm.tool_classifier import DEFAULT_TOOL_CALL_LIMIT, classify_sink_with_tools
from schemas.audit_schema import MigrationDifficulty, UsageCategory

SOURCE = """\
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(hash, v, r, s);
    }
}
"""
VALID = json.dumps(
    {
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "HIGH",
        "rationale": "Recovers the signer.",
        "migration_guidance": "Verify a post-quantum signature instead.",
    }
)
FREE_TEXT = json.dumps(
    {
        "usage_category": "signature verification",
        "migration_difficulty": "low",
        "rationale": "Recovers the signer.",
        "migration_guidance": "Avoid malleable signatures.",
    }
)
TOOL_REQUEST = json.dumps({"tool": "enclosing_function", "arguments": {}})
FEEDBACK_LINE = "The previous answer was not valid:"
ALLOWED_VALUES = [member.value for member in UsageCategory] + [
    member.value for member in MigrationDifficulty
]


def _sink(tmp_path: Path) -> dict[str, str | int]:
    path = tmp_path / "Auth.sol"
    path.write_text(SOURCE, encoding="utf-8")
    lines = SOURCE.splitlines()
    return {
        "file_path": str(path),
        "line_number": 5,
        "matched_pattern": "ecrecover",
        "sink_line": lines[4],
        "context_window": "\n".join(lines[2:6]),
    }


class LiteralModel:
    """Answer with allowed values only when the prompt lists every one of them."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.prompts.append(prompt)
        return VALID if all(value in prompt for value in ALLOWED_VALUES) else FREE_TEXT


class CorrectsWhenTold:
    """Answer in free text until the prompt carries the validation error."""

    def __init__(self, first: str = FREE_TEXT) -> None:
        self.first = first
        self.prompts: list[str] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.prompts.append(prompt)
        return VALID if FEEDBACK_LINE in prompt else self.first


class Scripted:
    """Give the scripted answers in order, repeating the last one."""

    def __init__(self, answers: list[str]) -> None:
        self.answers = answers
        self.prompts: list[str] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.prompts.append(prompt)
        return self.answers[min(len(self.prompts), len(self.answers)) - 1]


# --- The shared instructions -------------------------------------------------------------


@pytest.mark.parametrize("value", ALLOWED_VALUES)
def test_task_description_lists_every_allowed_value(value: str) -> None:
    assert value in describe_classification_task()


def test_task_description_names_the_keys_and_the_purpose() -> None:
    text = describe_classification_task()
    for key in ["usage_category", "migration_difficulty", "rationale", "migration_guidance"]:
        assert f"- {key}: " in text
    assert "quantum-vulnerable" in text
    assert "post-quantum" in text
    assert "exactly as listed" in text
    assert text.endswith("\n")


def test_task_description_groups_the_values_by_field() -> None:
    lines = describe_classification_task().splitlines()
    usage = next(line for line in lines if line.startswith("- usage_category"))
    difficulty = next(line for line in lines if line.startswith("- migration_difficulty"))
    assert [value for value in ALLOWED_VALUES if value in usage] == [
        member.value for member in UsageCategory
    ]
    assert all(member.value in difficulty for member in MigrationDifficulty)
    assert "AUTH_SIGNER_CHECK" not in difficulty


def test_error_feedback_quotes_the_error_and_asks_for_a_correction() -> None:
    text = error_feedback(ValueError("usage_category: not an allowed value"))
    assert text == (
        "\nThe previous answer was not valid:\n"
        "usage_category: not an allowed value\n"
        "Return corrected JSON only.\n"
    )


def test_error_feedback_is_cut_at_its_limit() -> None:
    at_limit = error_feedback("e" * MAX_ERROR_FEEDBACK_CHARS)
    assert "e" * MAX_ERROR_FEEDBACK_CHARS + "\n" in at_limit
    assert " ..." not in at_limit
    over = error_feedback("e" * (MAX_ERROR_FEEDBACK_CHARS + 1))
    assert "e" * MAX_ERROR_FEEDBACK_CHARS + " ...\n" in over
    assert "e" * (MAX_ERROR_FEEDBACK_CHARS + 1) not in over


# --- The tool loop -----------------------------------------------------------------------


def test_tool_loop_prompt_lets_a_literal_model_answer_at_once(tmp_path: Path) -> None:
    """Before the fix this took seven calls and then failed."""
    model = LiteralModel()
    finding = classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert finding.migration_difficulty is MigrationDifficulty.HIGH
    assert len(model.prompts) == 1


@pytest.mark.parametrize("value", ALLOWED_VALUES)
def test_tool_loop_prompt_holds_every_allowed_value(tmp_path: Path, value: str) -> None:
    model = Scripted([VALID])
    classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    assert value in model.prompts[0]


def test_tool_loop_prompt_keeps_the_tool_request_and_the_sink(tmp_path: Path) -> None:
    model = Scripted([VALID])
    sink = _sink(tmp_path)
    classify_sink_with_tools(sink, model, source_text=SOURCE)
    prompt = model.prompts[0]
    assert '{"tool": "enclosing_function"|"nearby_declarations", "arguments": {}}' in prompt
    assert f"file_path: {sink['file_path']}\n" in prompt
    assert "line_number: 5\n" in prompt
    assert "matched_pattern: ecrecover\n" in prompt
    assert f"context_window:\n{sink['context_window']}\n" in prompt
    assert FEEDBACK_LINE not in prompt


def test_tool_loop_tells_the_model_why_an_answer_was_refused(tmp_path: Path) -> None:
    model = CorrectsWhenTold()
    finding = classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert len(model.prompts) == 2
    assert FEEDBACK_LINE not in model.prompts[0]
    second = model.prompts[1]
    assert FEEDBACK_LINE in second
    assert "usage_category" in second and "migration_difficulty" in second
    assert "signature verification" in second
    assert second.endswith("Return corrected JSON only.\n")


@pytest.mark.parametrize("answer", ["this is not JSON", "[1, 2]", '"text"', ""])
def test_tool_loop_tells_the_model_when_its_answer_was_not_an_object(
    tmp_path: Path, answer: str
) -> None:
    model = CorrectsWhenTold(first=answer)
    classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    assert len(model.prompts) == 2
    assert FEEDBACK_LINE in model.prompts[1]


def test_tool_loop_drops_the_error_once_the_model_answers_properly(tmp_path: Path) -> None:
    model = Scripted([FREE_TEXT, TOOL_REQUEST, VALID])
    classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    first, second, third = model.prompts
    assert FEEDBACK_LINE not in first
    assert FEEDBACK_LINE in second
    assert FEEDBACK_LINE not in third
    assert "tool_results:\nenclosing_function: " in third


def test_tool_loop_keeps_the_tool_results_beside_the_error(tmp_path: Path) -> None:
    model = Scripted([TOOL_REQUEST, FREE_TEXT, VALID])
    classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    third = model.prompts[2]
    assert "tool_results:\nenclosing_function: " in third
    assert third.index("tool_results:") < third.index(FEEDBACK_LINE)


def test_tool_loop_still_stops_a_model_that_never_corrects_itself(tmp_path: Path) -> None:
    model = Scripted([FREE_TEXT])
    with pytest.raises(ClassificationError, match="failed to classify sink with tools"):
        classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    assert len(model.prompts) == DEFAULT_TOOL_CALL_LIMIT + ClassifierConfig().max_attempts + 1


def test_tool_loop_feedback_does_not_grow_with_the_answer(tmp_path: Path) -> None:
    huge = json.dumps({"usage_category": "x" * 20_000, "migration_difficulty": "LOW"})
    model = Scripted([huge, VALID])
    classify_sink_with_tools(_sink(tmp_path), model, source_text=SOURCE)
    assert len(model.prompts[1]) < len(model.prompts[0]) + MAX_ERROR_FEEDBACK_CHARS + 200


# --- Investigation and the whole of full mode ----------------------------------------------


def test_investigation_prompt_lets_a_literal_model_answer(tmp_path: Path) -> None:
    model = LiteralModel()
    finding = investigate_sink(_sink(tmp_path), model, source_text=SOURCE)
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert len(model.prompts) == 1


@pytest.mark.parametrize("value", ALLOWED_VALUES)
def test_investigation_prompt_holds_every_allowed_value(tmp_path: Path, value: str) -> None:
    model = Scripted([VALID])
    investigate_sink(_sink(tmp_path), model, source_text=SOURCE)
    assert value in model.prompts[0]


def test_investigation_prompt_keeps_its_steps_tools_and_window(tmp_path: Path) -> None:
    model = Scripted([TOOL_REQUEST, VALID])
    sink = _sink(tmp_path)
    investigate_sink(sink, model, source_text=SOURCE)
    first, second = model.prompts
    assert "step: 1/4\n" in first and "step: 2/4\n" in second
    assert "allowed_tools: enclosing_function, nearby_declarations\n" in first
    assert 'Tool request JSON: {"tool": "<name>", "arguments": {}}\n' in first
    assert f"context_window:\n{sink['context_window']}\n" in first
    assert "observations:\nenclosing_function: " in second


def test_investigation_still_refuses_a_free_text_answer(tmp_path: Path) -> None:
    with pytest.raises(InvestigationError, match="invalid classification payload"):
        investigate_sink(_sink(tmp_path), Scripted([FREE_TEXT]), source_text=SOURCE)


def test_full_mode_classifies_with_a_literal_model(tmp_path: Path) -> None:
    model = LiteralModel()
    finding = classify_sink_for_full_mode(_sink(tmp_path), model, source_text=SOURCE)
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert finding.migration_difficulty is MigrationDifficulty.HIGH
    assert finding.line_number == 5
    assert len(model.prompts) == 1
