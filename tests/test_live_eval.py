"""Tests for the optional live LLM evaluation harness."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.live_eval import (
    LiveEvalError,
    MockClassificationClient,
    PathGuardClient,
    estimate_live_eval_cost,
    golden_files,
    iter_golden_sinks,
    live_eval_requested,
    prompt_path,
    require_live_eval_ready,
    run_classification_eval,
    run_live_eval,
    run_mocked_eval,
)
from evals.run_live_eval import main

from llm.classifier import OpenAICompatibleClient, build_classification_prompt
from llm.corpus_classifier import LocalPathError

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


# --- What a prompt says about this machine (issue #197) ---------------------------------


class _RecordingClient(MockClassificationClient):
    """A mocked client that can also be asked what it was sent."""

    @property
    def prompts(self) -> list[str]:
        return [prompt for _, prompt in self.calls]


def _file_path_lines(prompts: list[str]) -> list[str]:
    return [
        line.removeprefix("file_path: ")
        for prompt in prompts
        for line in prompt.splitlines()
        if line.startswith("file_path: ")
    ]


def test_local_directories_are_the_checkout_and_the_home_directory() -> None:
    forbidden = PathGuardClient(MockClassificationClient()).forbidden
    assert str(REPO_ROOT) in forbidden
    assert str(Path.home()) in forbidden
    assert all(forbidden)


def test_no_prompt_of_the_mocked_run_names_a_directory_of_this_machine() -> None:
    client = _RecordingClient()
    run_classification_eval(client)
    assert len(client.prompts) == 20
    for prompt in client.prompts:
        assert str(REPO_ROOT) not in prompt
        assert str(Path.home()) not in prompt


def test_each_prompt_names_its_fixture_relative_to_the_repository() -> None:
    client = _RecordingClient()
    run_classification_eval(client)
    names = _file_path_lines(client.prompts)
    assert len(names) == 20
    fixtures = {path.name for path in (REPO_ROOT / "evals" / "golden_dataset").glob("*.sol")}
    for name in names:
        assert name.startswith("evals/golden_dataset/")
        assert name.removeprefix("evals/golden_dataset/") in fixtures
        assert not Path(name).is_absolute()


def test_golden_sinks_carry_the_relative_path() -> None:
    sinks = iter_golden_sinks()
    assert len(sinks) == 20
    assert {str(sink["file_path"]) for sink in sinks} <= {
        f"evals/golden_dataset/{path.name}"
        for path in (REPO_ROOT / "evals" / "golden_dataset").glob("*.sol")
    }


def test_golden_files_keep_the_real_path_for_reading() -> None:
    files = golden_files()
    assert [file.source_path.name for file in files] == sorted(
        path.name for path in (REPO_ROOT / "evals" / "golden_dataset").glob("*.sol")
    )
    for file in files:
        assert file.source_path.is_file()
        for sink in file.sinks:
            assert sink["file_path"] == f"evals/golden_dataset/{file.source_path.name}"
    assert sum(len(file.sinks) for file in files) == 20


def test_evaluation_reads_sources_from_any_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = run_mocked_eval()
    assert result.sink_count == 20
    assert result.classified_count == 20
    assert result.citation_valid_count == 20
    assert result.failed_count == 0


def test_a_dataset_outside_the_repository_is_named_by_file_name(tmp_path: Path) -> None:
    dataset = tmp_path / "elsewhere"
    dataset.mkdir()
    source = (REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol").read_text(encoding="utf-8")
    (dataset / "ECDSA.sol").write_text(source, encoding="utf-8")
    client = _RecordingClient()
    result = run_classification_eval(client, dataset_dir=dataset)
    assert result.sink_count == 1
    assert result.citation_valid_count == 1
    assert _file_path_lines(client.prompts) == ["ECDSA.sol"]
    assert str(tmp_path) not in client.prompts[0]


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("evals/golden_dataset/ECDSA.sol", "evals/golden_dataset/ECDSA.sol"),
        ("evals/golden_dataset/../golden_dataset/RSA.sol", "evals/golden_dataset/RSA.sol"),
    ],
)
def test_prompt_path_inside_the_repository(relative: str, expected: str) -> None:
    dataset = REPO_ROOT / "evals" / "golden_dataset"
    assert prompt_path(REPO_ROOT / relative, dataset) == expected


def test_prompt_path_outside_the_repository_and_the_dataset_is_the_file_name(
    tmp_path: Path,
) -> None:
    dataset = tmp_path / "dataset"
    stray = tmp_path / "other" / "Stray.sol"
    assert prompt_path(dataset / "A.sol", dataset, root=tmp_path / "repo") == "A.sol"
    assert prompt_path(stray, dataset, root=tmp_path / "repo") == "Stray.sol"


def test_prompt_path_prefers_the_repository_to_the_dataset(tmp_path: Path) -> None:
    dataset = tmp_path / "evals" / "set"
    assert prompt_path(dataset / "A.sol", dataset, root=tmp_path) == "evals/set/A.sol"


@pytest.mark.parametrize("directory", [str(REPO_ROOT), str(Path.home())])
def test_guard_refuses_a_prompt_that_names_a_local_directory(directory: str) -> None:
    inner = MockClassificationClient()
    guard = PathGuardClient(inner)
    with pytest.raises(LocalPathError, match="directory of this machine"):
        guard.complete(f"file_path: {directory}/evals/golden_dataset/ECDSA.sol", model="m")
    assert inner.calls == []


def test_guard_error_does_not_repeat_the_directory() -> None:
    guard = PathGuardClient(MockClassificationClient())
    with pytest.raises(LocalPathError) as caught:
        guard.complete(f"see {Path.home()}/notes", model="m")
    assert str(Path.home()) not in str(caught.value)


def test_guard_sends_a_prompt_with_no_local_directory_unchanged() -> None:
    inner = MockClassificationClient()
    guard = PathGuardClient(inner)
    answer = guard.complete("file_path: evals/golden_dataset/ECDSA.sol", model="gpt-4o")
    assert json.loads(answer)["usage_category"] == "AUTH_SIGNER_CHECK"
    assert inner.calls == [("gpt-4o", "file_path: evals/golden_dataset/ECDSA.sol")]


def test_guard_ignores_an_empty_forbidden_name() -> None:
    inner = MockClassificationClient()
    guard = PathGuardClient(inner, forbidden=("", "/somewhere/else"))
    guard.complete("any prompt", model="m")
    assert len(inner.calls) == 1


def test_guard_uses_the_directories_it_is_given() -> None:
    guard = PathGuardClient(MockClassificationClient(), forbidden=("/srv/checkout",))
    with pytest.raises(LocalPathError):
        guard.complete("file_path: /srv/checkout/A.sol", model="m")


def test_live_run_guards_an_injected_client(tmp_path: Path) -> None:
    """A fixture whose own text names the home directory is not sent."""
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    source = (REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol").read_text(encoding="utf-8")
    (dataset / "ECDSA.sol").write_text(
        source.replace("ecrecover(", f"/* {Path.home()}/x */ ecrecover(", 1), encoding="utf-8"
    )
    client = MockClassificationClient()
    env = {"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "sk-test"}
    with pytest.raises(LocalPathError):
        run_live_eval(dataset_dir=dataset, env=env, client=client)
    assert client.calls == []


def test_live_run_guards_the_default_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no client passed in, the guard still stands before the network client."""
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    source = (REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol").read_text(encoding="utf-8")
    (dataset / "ECDSA.sol").write_text(
        source.replace("ecrecover(", f"/* {REPO_ROOT}/x */ ecrecover(", 1), encoding="utf-8"
    )
    sent: list[str] = []

    def no_network(self: object, prompt: str, *, model: str) -> str:
        sent.append(prompt)
        raise AssertionError("the network client must not be reached")

    monkeypatch.setattr(OpenAICompatibleClient, "complete", no_network)
    monkeypatch.setenv("LLM_API_KEY", "sk-test")
    with pytest.raises(LocalPathError):
        run_live_eval(dataset_dir=dataset, env={"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "sk-test"})
    assert sent == []


def test_live_run_with_clean_fixtures_passes_the_guard() -> None:
    client = _RecordingClient()
    result = run_live_eval(env={"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "sk-test"}, client=client)
    assert result.classified_count == 20
    assert len(client.prompts) == 20


def test_a_refused_prompt_stops_the_run_and_is_not_a_failed_classification() -> None:
    """The first prompt is refused: nothing is scored and nothing more is asked."""
    inner = MockClassificationClient()
    guard = PathGuardClient(inner, forbidden=("evals/golden_dataset/",))
    with pytest.raises(LocalPathError):
        run_classification_eval(guard)
    assert inner.calls == []


def test_cli_reports_a_refused_prompt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    source = (REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol").read_text(encoding="utf-8")
    (dataset / "ECDSA.sol").write_text(
        source.replace("ecrecover(", f"/* {Path.home()}/x */ ecrecover(", 1), encoding="utf-8"
    )
    monkeypatch.setenv("PQC_LIVE_LLM_EVAL", "1")
    monkeypatch.setenv("LLM_API_KEY", "sk-test")

    def no_network(self: object, prompt: str, *, model: str) -> str:
        raise AssertionError("the network client must not be reached")

    monkeypatch.setattr(OpenAICompatibleClient, "complete", no_network)
    assert main(["--live", "--dataset", str(dataset)]) == 2
    captured = capsys.readouterr()
    assert "directory of this machine" in captured.err
    assert str(Path.home()) not in captured.err
    assert '"sink_count"' not in captured.out


def test_estimate_does_not_depend_on_where_the_fixtures_are(tmp_path: Path) -> None:
    """The same fixtures under directories of different lengths cost the same to ask about."""
    golden = REPO_ROOT / "evals" / "golden_dataset"
    estimates = []
    for parent in ("a", "a-much-longer-directory-name-than-the-first"):
        dataset = tmp_path / parent / "set"
        dataset.mkdir(parents=True)
        for fixture in golden.glob("*.sol"):
            (dataset / fixture.name).write_text(
                fixture.read_text(encoding="utf-8"), encoding="utf-8"
            )
        estimates.append(estimate_live_eval_cost(dataset))
    assert estimates[0] == estimates[1]
    assert estimates[0].sink_count == 20


def test_estimate_is_made_from_prompts_with_no_local_directory() -> None:
    sinks = iter_golden_sinks()
    for sink in sinks:
        assert str(REPO_ROOT) not in build_classification_prompt(sink)
    assert estimate_live_eval_cost().estimated_input_tokens == sum(
        max(1, (len(build_classification_prompt(sink)) + 80) // 4) for sink in sinks
    )


def test_readme_estimate_is_the_one_the_code_gives() -> None:
    estimate = estimate_live_eval_cost()
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"one pass is about ${estimate.one_pass_usd:.6f}." in readme
    assert (
        f"can raise that to {estimate.retry_ceiling_calls} calls and about "
        f"${estimate.retry_ceiling_usd:.6f}." in readme
    )
    assert f"{estimate.fast_calls} fast-model calls" in readme
    assert f"{estimate.reasoning_calls} reasoning-model calls" in readme


def test_readme_says_what_a_prompt_holds() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "its path relative to the repository, such as `evals/golden_dataset/ECDSA.sol`" in readme
    assert "refuses to send a prompt that names the checkout's directory" in readme


def test_prompt_path_keeps_a_folder_inside_the_dataset(tmp_path: Path) -> None:
    dataset = tmp_path / "dataset"
    nested = dataset / "sub" / "A.sol"
    assert prompt_path(nested, dataset, root=tmp_path / "repo") == "sub/A.sol"


@pytest.mark.parametrize("named", ["/srv/first", "/srv/second", "/srv/third"])
def test_guard_checks_every_directory_it_is_given(named: str) -> None:
    inner = MockClassificationClient()
    guard = PathGuardClient(inner, forbidden=("/srv/first", "/srv/second", "/srv/third"))
    with pytest.raises(LocalPathError):
        guard.complete(f"file_path: {named}/A.sol", model="m")
    assert inner.calls == []
