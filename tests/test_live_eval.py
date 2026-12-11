"""Tests for the optional live LLM evaluation harness."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.live_eval import (
    LiveEvalError,
    MockClassificationClient,
    estimate_live_eval_cost,
    live_eval_requested,
    require_live_eval_ready,
    run_classification_eval,
    run_live_eval,
    run_mocked_eval,
)
from evals.run_live_eval import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_mocked_eval_scores_schema_valid_classifications() -> None:
    result = run_mocked_eval()
    assert result.live is False
    assert result.sink_count == 20
    assert result.classified_count == 20
    assert result.schema_valid_rate == 1.0
    assert result.citation_valid_rate == 1.0
    assert result.failed_count == 0


def test_mocked_client_records_one_call_per_sink() -> None:
    client = MockClassificationClient()
    result = run_classification_eval(client)
    assert len(client.calls) == result.sink_count
    assert result.classified_count == 20


def test_invalid_mock_payload_counts_as_failure() -> None:
    client = MockClassificationClient(payload={"usage_category": "NOT_A_CATEGORY"})
    result = run_classification_eval(client)
    assert result.failed_count == result.sink_count
    assert result.classified_count == 0
    assert result.schema_valid_rate == 0.0


def test_empty_dataset_scores_as_complete(tmp_path: Path) -> None:
    result = run_mocked_eval(tmp_path)
    assert result.sink_count == 0
    assert result.schema_valid_rate == 1.0
    assert result.citation_valid_rate == 1.0


def test_live_eval_disabled_without_flag() -> None:
    assert live_eval_requested({}) is False
    assert live_eval_requested({"PQC_LIVE_LLM_EVAL": "0"}) is False
    assert live_eval_requested({"PQC_LIVE_LLM_EVAL": "true"}) is False
    with pytest.raises(LiveEvalError, match="PQC_LIVE_LLM_EVAL=1"):
        require_live_eval_ready({"LLM_API_KEY": "sk-test"})
    with pytest.raises(LiveEvalError, match="PQC_LIVE_LLM_EVAL=1"):
        run_live_eval(env={"LLM_API_KEY": "sk-test"})


def test_live_eval_requires_credentials() -> None:
    with pytest.raises(LiveEvalError, match="missing API key"):
        require_live_eval_ready({"PQC_LIVE_LLM_EVAL": "1"})
    with pytest.raises(LiveEvalError, match="missing API key"):
        require_live_eval_ready({"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": ""})
    with pytest.raises(LiveEvalError, match="missing API key"):
        require_live_eval_ready({"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "your_key_here"})
    with pytest.raises(LiveEvalError, match="missing API key"):
        run_live_eval(env={"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "   "})


def test_live_eval_accepts_injected_client_without_network() -> None:
    client = MockClassificationClient()
    result = run_live_eval(
        env={"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "sk-test"},
        client=client,
    )
    assert result.live is True
    assert result.classified_count == 20
    assert len(client.calls) == 20


def test_estimate_counts_golden_requests_and_cost() -> None:
    estimate = estimate_live_eval_cost()
    assert estimate.sink_count == 20
    assert estimate.fast_calls + estimate.reasoning_calls == 20
    assert estimate.fast_calls == 10
    assert estimate.reasoning_calls == 10
    assert estimate.one_pass_usd > 0
    assert estimate.retry_ceiling_calls == 20 * 3 * 3
    assert estimate.retry_ceiling_usd == pytest.approx(estimate.one_pass_usd * 9)
    assert estimate.estimated_input_tokens > 0


def test_cli_estimate_does_not_classify(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--estimate"]) == 0
    output = capsys.readouterr().out
    assert "sink_count: 20" in output
    assert "one_pass_usd:" in output


def test_cli_mocked_path_succeeds(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    output = capsys.readouterr().out
    payload = json.loads(output[output.index("{") :])
    assert payload["live"] is False
    assert payload["schema_valid_rate"] == 1.0
    assert payload["sink_count"] == 20


def test_cli_live_path_refuses_without_flag(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("PQC_LIVE_LLM_EVAL", raising=False)
    monkeypatch.setenv("LLM_API_KEY", "sk-test")
    assert main(["--live"]) == 2
    assert "PQC_LIVE_LLM_EVAL=1" in capsys.readouterr().err


def test_cli_live_path_refuses_missing_credentials(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("PQC_LIVE_LLM_EVAL", "1")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    assert main(["--live"]) == 2
    assert "missing API key" in capsys.readouterr().err


def test_default_ci_does_not_run_live_eval() -> None:
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    evals = (REPO_ROOT / ".github" / "workflows" / "evals.yml").read_text(encoding="utf-8")
    assert "--live" not in ci
    assert "run_live_eval.py --live" not in evals
    assert "PQC_LIVE_LLM_EVAL" not in ci


def test_eval_result_round_trip_json() -> None:
    result = run_mocked_eval()
    restored = json.loads(json.dumps(result.as_dict()))
    assert restored["sink_count"] == result.sink_count
    assert restored["live"] is False
