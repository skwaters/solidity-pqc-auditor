"""Stored model answers for the Auditor page's samples (#206), with a fake model."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from corpus.index import load_findings_index
from llm import sample_classifier
from llm.classifier import Completion, ModelRouterConfig
from llm.corpus_classifier import (
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    LIVE_FLAG,
    ClassifiedFindings,
    CorpusClassificationError,
    DifficultySource,
    PlannedSink,
    RunOutcome,
    StoredClassification,
    StoredModelUsage,
    context_digest,
    load_classified,
    plan_sinks,
    render_classified,
    sink_difficulty,
    write_classified,
)
from llm.corpus_classifier import DEFAULT_OUTPUT as CORPUS_ANSWERS
from llm.metered import PRICES, ModelUsage
from llm.sample_classifier import (
    DEFAULT_OUTPUT,
    DEFAULT_SAMPLE_BUDGET_USD,
    add_run,
    corpus_answers,
    main,
    pending_samples,
    plan_sample_sinks,
    refresh,
    sample_finding_id,
)
from pipeline.sample_scans import SAMPLES_DIR, SHOWN_UNDER, SampleScansError, load_sample_scans
from scanner.web import WEB_WINDOW_SIZE
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    SETTLED_WITHOUT_SIGNER,
    SETTLED_WITHOUT_SIGNER_REASONS,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
    signer_fields,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
REFRESH = "run: python -m llm.sample_classifier --refresh"
ANSWER = json.dumps(
    {
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "rationale": "Recovers the signer and compares it.",
        "migration_guidance": "Move the check behind a verifier interface.",
    }
)
KEY_ONLY = """\
pragma solidity ^0.8.20;
contract Vault {
    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""
# A sample with one finding, which checks no signer. The scanner settles it by its kind,
# as it settles every finding of a file scanned alone. A test about a finding left to the
# model makes one of it with ``_unread``.
UNSETTLED = (SAMPLES_DIR / "Modexp.sol").read_text(encoding="utf-8")
CORPUS_FOLDER = "tracked"


class FakeTransport:
    """Answer every prompt with the same text and record what was sent."""

    def __init__(self, answer: str = ANSWER, *, prompt_tokens: int = 500) -> None:
        self.answer = answer
        self.prompt_tokens = prompt_tokens
        self.calls: list[tuple[str, str]] = []

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        self.calls.append((model, prompt))
        return Completion(text=self.answer, prompt_tokens=self.prompt_tokens, completion_tokens=60)

    def complete(self, prompt: str, *, model: str) -> str:
        return self.complete_with_usage(prompt, model=model).text


@pytest.fixture(scope="module")
def samples() -> list[PlannedSink]:
    return plan_sample_sinks()


@pytest.fixture(scope="module")
def corpus() -> list[PlannedSink]:
    return plan_sinks(DEFAULT_MANIFEST, load_findings_index(DEFAULT_INDEX))


@pytest.fixture(scope="module")
def stored() -> ClassifiedFindings:
    return load_classified(DEFAULT_OUTPUT)


@pytest.fixture
def at_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)


def _support(item: PlannedSink) -> SignerSupport:
    return signer_fields(item.sink)["signer_support"]


def _answer(item: PlannedSink, **overrides: object) -> StoredClassification:
    """A model's own answer about ``item``, as full mode stores one the scanner settles not."""
    fields: dict[str, object] = {
        "finding_id": item.finding_id,
        "context_sha256": context_digest(str(item.sink["context_window"])),
        "usage_category": "TOKEN_PERMIT",
        "migration_difficulty": "MEDIUM",
        "difficulty_by": "MODEL",
        "rationale": "Checks a permit.",
        "migration_guidance": "Change the check.",
        "model": "gpt-4o-mini",
    }
    fields.update(overrides)
    return StoredClassification.model_validate(fields)


def _settled_answer(item: PlannedSink, **overrides: object) -> StoredClassification:
    support = _support(item)
    return _answer(
        item,
        migration_difficulty=SETTLED_DIFFICULTY[support].value,
        difficulty_by="SCANNER",
        difficulty_reason=SETTLED_DIFFICULTY_REASONS[support],
        **overrides,
    )


def _file(*entries: StoredClassification, **overrides: object) -> ClassifiedFindings:
    fields: dict[str, object] = {"generated_on": "2026-12-01", "classifications": list(entries)}
    fields.update(overrides)
    return ClassifiedFindings.model_validate(fields)


def _tree(root: Path, sample: str = KEY_ONLY, tracked: str | None = None) -> None:
    """Write one sample and one tracked file under ``root``."""
    (root / SHOWN_UNDER).mkdir(parents=True)
    (root / CORPUS_FOLDER).mkdir()
    (root / SHOWN_UNDER / "A.sol").write_text(sample, encoding="utf-8")
    (root / CORPUS_FOLDER / "A.sol").write_text(
        sample if tracked is None else tracked, encoding="utf-8"
    )


def _unread(item: PlannedSink) -> PlannedSink:
    """Return the finding as a scan that read no route to it answers: nothing is settled."""
    sink: Any = {**item.sink, "signer_support": SignerSupport.NOT_REACHED.value}
    assert sink_difficulty(sink) is None
    return PlannedSink(finding_id=item.finding_id, sink=sink, model=item.model)


def _planned(root: Path, *, unread: bool = False) -> tuple[list[PlannedSink], list[PlannedSink]]:
    """The sample findings and the tracked findings of a tree written by ``_tree``.

    With ``unread`` every finding is one the scanner leaves to the model.
    """
    samples = plan_sample_sinks(root / SHOWN_UNDER)
    tracked = [
        PlannedSink(finding_id=f"corpus:{item.finding_id}", sink=item.sink, model=item.model)
        for item in plan_sample_sinks(root / CORPUS_FOLDER, shown_under=CORPUS_FOLDER)
    ]
    if unread:
        return [_unread(item) for item in samples], [_unread(item) for item in tracked]
    return samples, tracked


# --- Naming and planning -----------------------------------------------------------------


def test_a_sample_finding_is_named_by_sample_line_and_pattern() -> None:
    assert sample_finding_id("Safe.sol", 315, "isValidSignature") == "Safe.sol:315:isValidSignature"
    assert sample_finding_id("A.sol", 1, "ECDSA.") != sample_finding_id("A.sol", 11, "ECDSA.")


def test_the_page_builds_the_same_name() -> None:
    script = (REPO_ROOT / "website" / "auditor.js").read_text(encoding="utf-8")
    assert "const id = `${fileName}:${finding.line_number}:${finding.matched_pattern}`;" in script


def test_plan_names_every_finding_the_page_shows_for_a_sample(samples: list[PlannedSink]) -> None:
    shown = [
        (sample_finding_id(name, finding.line_number, finding.matched_pattern), finding)
        for name, report in load_sample_scans().items()
        for finding in report.findings
    ]
    assert [item.finding_id for item in samples] == [name for name, _finding in shown]
    assert len(samples) == 23
    for item, (_name, finding) in zip(samples, shown, strict=True):
        assert item.sink["context_window"] == finding.context_window
        assert item.sink["file_path"] == finding.file_path
        assert _support(item) is finding.signer_support


def test_plan_gives_each_finding_a_repository_path_and_a_routed_model(
    samples: list[PlannedSink],
) -> None:
    for item in samples:
        name = item.finding_id.split(":", 1)[0]
        assert item.sink["file_path"] == f"website/samples/{name}"
        assert (REPO_ROOT / str(item.sink["file_path"])).is_file()
    models = {item.finding_id: item.model for item in samples}
    assert models["ECDSA.sol:148:ecrecover"] == "gpt-4o-mini"
    assert models["Modexp.sol:6:0x05"] == "gpt-4o"
    routed = plan_sample_sinks(router=ModelRouterConfig(fast_model="fast", reasoning_model="slow"))
    assert {item.model for item in routed} == {"fast", "slow"}


def test_plan_shows_findings_under_the_folder_it_is_given(tmp_path: Path) -> None:
    (tmp_path / "A.sol").write_text(KEY_ONLY, encoding="utf-8")
    (item,) = plan_sample_sinks(tmp_path, shown_under="here")
    assert item.sink["file_path"] == "here/A.sol"
    assert item.finding_id == "A.sol:4:ecrecover"
    assert _support(item) is SignerSupport.KEY_ONLY


def test_samples_are_scanned_with_the_page_s_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "A.sol").write_text(KEY_ONLY, encoding="utf-8")
    seen: list[dict[str, Any]] = []

    def record(source: str, **options: Any) -> list[dict[str, str | int]]:
        seen.append(options)
        return []

    monkeypatch.setattr("pipeline.sample_scans.scan_solidity_source", record)
    assert plan_sample_sinks(tmp_path) == []
    assert seen == [{"file_path": "website/samples/A.sol", "window_size": WEB_WINDOW_SIZE}]


def test_plan_refuses_a_folder_that_holds_no_sample(tmp_path: Path) -> None:
    with pytest.raises(SampleScansError):
        plan_sample_sinks(tmp_path)
    with pytest.raises(SampleScansError):
        plan_sample_sinks(tmp_path / "absent")


def test_plan_refuses_two_findings_with_one_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "A.sol").write_text(KEY_ONLY, encoding="utf-8")
    real = sample_classifier.scan_sample_sinks

    def twice(path: Path, shown_as: str) -> list[dict[str, str | int]]:
        return real(path, shown_as) * 2

    monkeypatch.setattr(sample_classifier, "scan_sample_sinks", twice)
    with pytest.raises(CorpusClassificationError, match="share a line and a pattern"):
        plan_sample_sinks(tmp_path)


# --- Answers taken from the tracked corpus -----------------------------------------------


def test_a_sample_finding_takes_the_answer_of_the_same_tracked_finding(tmp_path: Path) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, tracked = _planned(tmp_path, unread=True)
    (sample,), (same,) = samples, tracked
    answer = _answer(same, model="gpt-4o", migration_difficulty="HIGH")
    taken = corpus_answers(samples, tracked, _file(answer), root=tmp_path)
    assert taken == {
        sample.finding_id: _answer(sample, model="gpt-4o", migration_difficulty="HIGH")
    }
    assert taken[sample.finding_id].finding_id == "A.sol:6:0x05"
    assert taken[sample.finding_id].difficulty_by is DifficultySource.MODEL


def test_a_taken_answer_gets_the_difficulty_the_sample_s_own_scan_settles(tmp_path: Path) -> None:
    _tree(tmp_path)
    samples, tracked = _planned(tmp_path)
    (sample,), (same,) = samples, tracked
    # The stored corpus answer still holds a model's value: the sample's scan decides.
    taken = corpus_answers(samples, tracked, _file(_answer(same)), root=tmp_path)
    entry = taken[sample.finding_id]
    assert entry.migration_difficulty is MigrationDifficulty.HIGH
    assert entry.difficulty_by is DifficultySource.SCANNER
    assert entry.difficulty_reason == SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY]
    assert entry.usage_category is UsageCategory.TOKEN_PERMIT
    assert entry.rationale == "Checks a permit."
    assert entry == _settled_answer(sample)


def test_an_answer_that_lost_the_model_s_difficulty_is_not_taken_where_none_is_settled(
    tmp_path: Path,
) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, tracked = _planned(tmp_path, unread=True)
    settled_elsewhere = _answer(
        tracked[0],
        migration_difficulty="HIGH",
        difficulty_by="SCANNER",
        difficulty_reason=SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY],
    )
    assert corpus_answers(samples, tracked, _file(settled_elsewhere), root=tmp_path) == {}


def test_an_answer_about_other_quoted_source_is_not_taken_even_when_it_is_current(
    tmp_path: Path,
) -> None:
    # The tracked finding quotes other text and its answer is up to date for that text.
    _tree(tmp_path, UNSETTLED)
    samples, tracked = _planned(tmp_path, unread=True)
    moved = _other_text(tracked[0])
    current = _answer(moved)
    assert current.context_sha256 == context_digest("other")
    assert corpus_answers(samples, [moved], _file(current), root=tmp_path) == {}


def test_a_fitted_answer_is_named_and_digested_as_the_sample_finding(tmp_path: Path) -> None:
    (tmp_path / "A.sol").write_text(UNSETTLED, encoding="utf-8")
    (scanned,) = plan_sample_sinks(tmp_path)
    item = _unread(scanned)
    elsewhere = _answer(item, finding_id="corpus:x", context_sha256="d" * 64)
    fitted = sample_classifier._with_scanner_difficulty(item, elsewhere)
    assert fitted == _answer(item)
    assert fitted is not None and fitted.context_sha256 != "d" * 64


def test_a_fitted_answer_takes_the_difficulty_of_the_kind_of_line(tmp_path: Path) -> None:
    """The sample as it is scanned checks no signer, so its kind settles it."""
    (tmp_path / "A.sol").write_text(UNSETTLED, encoding="utf-8")
    (item,) = plan_sample_sinks(tmp_path)
    assert _support(item) is SignerSupport.NOT_APPLICABLE
    kind = PrimitiveType.MODEXP_PRECOMPILE
    for answer in (
        _answer(item, migration_difficulty="LOW"),
        _answer(
            item,
            migration_difficulty="HIGH",
            difficulty_by="SCANNER",
            difficulty_reason=SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY],
        ),
    ):
        fitted = sample_classifier._with_scanner_difficulty(item, answer)
        assert fitted is not None
        assert fitted.difficulty_by is DifficultySource.SCANNER
        assert fitted.migration_difficulty is SETTLED_WITHOUT_SIGNER[kind]
        assert fitted.difficulty_reason == SETTLED_WITHOUT_SIGNER_REASONS[kind]
        assert (fitted.rationale, fitted.model) == (answer.rationale, answer.model)


def _other_line(item: PlannedSink) -> PlannedSink:
    return PlannedSink(item.finding_id, {**item.sink, "line_number": 99}, item.model)


def _other_pattern(item: PlannedSink) -> PlannedSink:
    return PlannedSink(item.finding_id, {**item.sink, "matched_pattern": "ECDSA."}, item.model)


def _other_text(item: PlannedSink) -> PlannedSink:
    return PlannedSink(item.finding_id, {**item.sink, "context_window": "other"}, item.model)


def _missing_file(item: PlannedSink) -> PlannedSink:
    return PlannedSink(item.finding_id, {**item.sink, "file_path": "tracked/No.sol"}, item.model)


@pytest.mark.parametrize("change", [_other_line, _other_pattern, _other_text, _missing_file])
def test_an_answer_about_another_finding_is_not_taken(tmp_path: Path, change: Any) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, tracked = _planned(tmp_path, unread=True)
    answer = _answer(tracked[0])
    assert corpus_answers(samples, tracked, _file(answer), root=tmp_path) != {}
    moved = [change(tracked[0])]
    assert corpus_answers(samples, moved, _file(answer), root=tmp_path) == {}


def test_an_answer_from_a_file_with_other_text_is_not_taken(tmp_path: Path) -> None:
    # The finding's line, pattern and quoted source are the same; the file is not.
    padded = UNSETTLED + "\n" * 40
    _tree(tmp_path, padded, padded + "// more\n")
    samples, tracked = _planned(tmp_path)
    assert tracked[0].sink["context_window"] == samples[0].sink["context_window"]
    assert tracked[0].sink["line_number"] == samples[0].sink["line_number"]
    assert corpus_answers(samples, tracked, _file(_answer(tracked[0])), root=tmp_path) == {}


def test_an_out_of_date_or_missing_corpus_answer_is_not_taken(tmp_path: Path) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, tracked = _planned(tmp_path, unread=True)
    stale = _answer(tracked[0], context_sha256="b" * 64)
    assert corpus_answers(samples, tracked, _file(stale), root=tmp_path) == {}
    assert corpus_answers(samples, tracked, _file(), root=tmp_path) == {}
    assert corpus_answers(samples, [], _file(_answer(tracked[0])), root=tmp_path) == {}
    assert corpus_answers([], tracked, _file(_answer(tracked[0])), root=tmp_path) == {}


def test_the_published_samples_take_sixteen_answers_from_the_corpus(
    samples: list[PlannedSink], corpus: list[PlannedSink]
) -> None:
    taken = corpus_answers(samples, corpus, load_classified(CORPUS_ANSWERS))
    assert len(taken) == 16
    assert {name.split(":", 1)[0] for name in taken} == {
        "ECDSA.sol",
        "Forwarder.sol",
        "Groth16Verifier.sol",
        "OCR2Base.sol",
        "P256.sol",
        "Safe.sol",
        "ValidatorAnnounce.sol",
    }


# --- Refresh -----------------------------------------------------------------------------


def test_refresh_prefers_the_corpus_answer_to_the_file_s_own(tmp_path: Path) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, _tracked = _planned(tmp_path, unread=True)
    own = _answer(samples[0], rationale="Old.")
    new = _answer(samples[0], rationale="From the corpus.")
    result = refresh(_file(own), samples, {samples[0].finding_id: new}, today="2026-12-23")
    assert result.classifications == [new]
    assert result.generated_on == "2026-12-23"


def test_refresh_keeps_an_own_answer_whose_source_is_unchanged(tmp_path: Path) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, _tracked = _planned(tmp_path, unread=True)
    usage = [StoredModelUsage(model="gpt-4o", calls=2, prompt_tokens=9, completion_tokens=3,
                              cost_usd=0.01)]  # fmt: skip
    previous = _file(_answer(samples[0]), usage=usage, cost_usd=0.01)
    result = refresh(previous, samples, {}, today="2026-12-23")
    assert result == previous
    assert result.generated_on == "2026-12-01"
    assert result.usage == usage


def test_refresh_drops_an_answer_whose_source_changed_or_whose_finding_is_gone(
    tmp_path: Path,
) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, _tracked = _planned(tmp_path, unread=True)
    changed = _answer(samples[0], context_sha256="c" * 64)
    gone = _answer(samples[0], finding_id="Gone.sol:1:ecrecover")
    result = refresh(_file(changed, gone, cost_usd=0.0), samples, {}, today="2026-12-23")
    assert result.classifications == []
    assert result.generated_on == "2026-12-23"


def test_refresh_applies_what_the_scanner_settles_now(tmp_path: Path) -> None:
    _tree(tmp_path)
    samples, _tracked = _planned(tmp_path)
    result = refresh(_file(_answer(samples[0])), samples, {}, today="2026-12-23")
    assert result.classifications == [_settled_answer(samples[0])]


def test_refresh_drops_an_answer_the_scanner_settled_once_and_no_longer_does(
    tmp_path: Path,
) -> None:
    _tree(tmp_path, UNSETTLED)
    samples, _tracked = _planned(tmp_path, unread=True)
    once = _answer(
        samples[0],
        migration_difficulty="HIGH",
        difficulty_by="SCANNER",
        difficulty_reason=SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY],
    )
    assert refresh(_file(once), samples, {}, today="2026-12-23").classifications == []


def test_refresh_starts_an_empty_file_when_there_is_none(samples: list[PlannedSink]) -> None:
    result = refresh(None, samples, {}, today="2026-12-23")
    assert result == ClassifiedFindings(generated_on="2026-12-23")
    assert pending_samples(result, samples) == list(samples)


def test_refresh_keeps_the_order_of_the_samples(
    samples: list[PlannedSink], stored: ClassifiedFindings
) -> None:
    backwards = _file(*reversed(stored.classifications))
    result = refresh(backwards, samples, {}, today="2026-12-23")
    assert result.classifications == stored.classifications


# --- Runs --------------------------------------------------------------------------------


def test_pending_samples_are_the_ones_with_no_answer(
    samples: list[PlannedSink], stored: ClassifiedFindings
) -> None:
    assert pending_samples(stored, samples) == []
    partial = _file(*stored.classifications[:5])
    assert pending_samples(partial, samples) == list(samples[5:])


def test_a_run_s_answers_and_spend_are_added_to_the_file(tmp_path: Path) -> None:
    (tmp_path / "A.sol").write_text(UNSETTLED, encoding="utf-8")
    (tmp_path / "B.sol").write_text(KEY_ONLY, encoding="utf-8")
    scanned, second = plan_sample_sinks(tmp_path)
    first = _unread(scanned)
    samples = [first, second]
    usage = [
        StoredModelUsage(model="gpt-4o", calls=2, prompt_tokens=9, completion_tokens=3, cost_usd=1)
    ]
    before = _file(_answer(first), usage=usage, cost_usd=1.0)
    outcome = RunOutcome(classified=[_settled_answer(second)])
    spent = {
        "gpt-4o": ModelUsage(calls=1, prompt_tokens=5, completion_tokens=1, cost_usd=0.25),
        "gpt-4o-mini": ModelUsage(
            calls=3, prompt_tokens=7, completion_tokens=2, cost_usd=0.0000004
        ),
    }
    after = add_run(before, outcome, spent, samples, today="2026-12-23")
    assert after.classifications == [_answer(first), _settled_answer(second)]
    assert after.generated_on == "2026-12-23"
    assert [record.model_dump() for record in after.usage] == [
        {"model": "gpt-4o", "calls": 3, "prompt_tokens": 14, "completion_tokens": 4,
         "cost_usd": 1.25},
        {"model": "gpt-4o-mini", "calls": 3, "prompt_tokens": 7, "completion_tokens": 2,
         "cost_usd": 0.0},
    ]  # fmt: skip
    assert after.cost_usd == 1.25
    # The file given is not changed.
    assert before.usage[0].calls == 2


def test_a_run_that_classified_nothing_keeps_the_date_and_still_counts_its_calls(
    tmp_path: Path,
) -> None:
    (tmp_path / "A.sol").write_text(UNSETTLED, encoding="utf-8")
    samples = [_unread(item) for item in plan_sample_sinks(tmp_path)]
    before = _file(_answer(samples[0]))
    spent = {"gpt-4o": ModelUsage(calls=3, prompt_tokens=5, completion_tokens=1, cost_usd=0.5)}
    after = add_run(before, RunOutcome(), spent, samples, today="2026-12-23")
    assert after.generated_on == "2026-12-01"
    assert after.classifications == before.classifications
    assert after.cost_usd == 0.5


def test_a_new_answer_replaces_the_stored_one(tmp_path: Path) -> None:
    (tmp_path / "A.sol").write_text(UNSETTLED, encoding="utf-8")
    samples = [_unread(item) for item in plan_sample_sinks(tmp_path)]
    newer = _answer(samples[0], rationale="Newer.")
    after = add_run(
        _file(_answer(samples[0])), RunOutcome(classified=[newer]), {}, samples, today="2026-12-23"
    )
    assert after.classifications == [newer]


# --- The command -------------------------------------------------------------------------


def _run(
    tmp_path: Path, *arguments: str, env: dict[str, str] | None = None, **kwargs: Any
) -> tuple[int, Path, FakeTransport]:
    transport = kwargs.pop("transport", None) or FakeTransport()
    output = tmp_path / "answers.json"
    code = main(
        ["--output", str(output), *arguments],
        env=env if env is not None else {},
        transport=transport,
        today="2026-12-24",
    )
    return code, output, transport


def test_command_prints_the_state_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, transport = _run(tmp_path)
    printed = capsys.readouterr().out
    assert code == 0
    assert transport.calls == []
    assert not output.exists()
    assert "Sample findings: 23" in printed
    assert "with a stored answer: 16" in printed
    assert "answer taken from the tracked corpus: 16" in printed
    # Every answer taken from the corpus is of a finding the scanner settles.
    assert "difficulty settled by the scanner: 16" in printed
    assert "with no answer yet: 7" in printed
    assert "one call per finding: 7 calls" in printed
    assert f"enforced budget: ${DEFAULT_SAMPLE_BUDGET_USD:.2f}" in printed
    assert f"No call was made. Pass --live with {LIVE_FLAG}=1 to run it." in printed


def test_default_budget_is_small() -> None:
    assert DEFAULT_SAMPLE_BUDGET_USD == 0.25


def test_refresh_command_writes_the_corpus_answers_and_makes_no_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stored: ClassifiedFindings
) -> None:
    code, output, transport = _run(tmp_path, "--refresh", "--live", env={LIVE_FLAG: "1"})
    assert code == 0
    assert transport.calls == []
    written = load_classified(output)
    assert len(written.classifications) == 16
    assert written.generated_on == "2026-12-24"
    assert written.usage == [] and written.cost_usd == 0.0
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    assert all(by_id[entry.finding_id] == entry for entry in written.classifications)
    assert "Wrote answers.json. No call was made." in capsys.readouterr().out


def test_refresh_command_leaves_the_published_file_as_it_is(tmp_path: Path) -> None:
    output = tmp_path / "answers.json"
    output.write_text(DEFAULT_OUTPUT.read_text(encoding="utf-8"), encoding="utf-8")
    code, _output, transport = _run(tmp_path, "--refresh")
    assert code == 0
    assert transport.calls == []
    assert output.read_text(encoding="utf-8") == DEFAULT_OUTPUT.read_text(encoding="utf-8"), REFRESH


@pytest.mark.parametrize(
    ("arguments", "env"),
    [
        ((), {LIVE_FLAG: "1"}),
        (("--live",), {}),
        (("--live",), {LIVE_FLAG: "0"}),
        (("--live",), {LIVE_FLAG: "yes"}),
    ],
)
def test_command_makes_no_call_unless_both_switches_are_on(
    tmp_path: Path, arguments: tuple[str, ...], env: dict[str, str]
) -> None:
    code, output, transport = _run(tmp_path, *arguments, env=env)
    assert code == (2 if arguments else 0)
    assert transport.calls == []
    assert not output.exists()


def test_live_command_classifies_only_the_findings_the_corpus_does_not_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at_root: None, samples: list[PlannedSink]
) -> None:
    code, output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    printed = capsys.readouterr().out
    assert code == 0
    assert len(transport.calls) == 7
    written = load_classified(output)
    assert [entry.finding_id for entry in written.classifications] == [
        item.finding_id for item in samples
    ]
    assert written.generated_on == "2026-12-24"
    assert {record.model: record.calls for record in written.usage} == {
        "gpt-4o": 3,
        "gpt-4o-mini": 4,
    }
    expected = 3 * PRICES["gpt-4o"].cost(500, 60) + 4 * PRICES["gpt-4o-mini"].cost(500, 60)
    assert written.cost_usd == pytest.approx(expected, abs=1e-6)
    assert "Classified 7 findings in 7 calls" in printed
    assert "Wrote answers.json: 23 answers" in printed
    prompts = "".join(prompt for _model, prompt in transport.calls)
    assert str(Path.home()) not in prompts
    assert "website/samples/Modexp.sol" in prompts
    # The scanner's difficulty replaces the fake model's MEDIUM where it settles one.
    by_id = {entry.finding_id: entry for entry in written.classifications}
    permit = by_id["ERC20Permit.sol:15:ECDSA."]
    assert permit.migration_difficulty is MigrationDifficulty.HIGH
    assert permit.difficulty_by is DifficultySource.SCANNER
    # It replaces it on a line that checks no signer as well, by the kind of line.
    modexp = by_id["Modexp.sol:6:0x05"]
    assert modexp.migration_difficulty is MigrationDifficulty.UNKNOWN
    assert modexp.difficulty_by is DifficultySource.SCANNER
    assert (
        modexp.difficulty_reason
        == (SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.MODEXP_PRECOMPILE])
    )
    assert all(entry.difficulty_by is DifficultySource.SCANNER for entry in written.classifications)

    # A second run has nothing left to do and makes no call.
    again = FakeTransport()
    code, _output, _ = _run(tmp_path, "--live", env={LIVE_FLAG: "1"}, transport=again)
    assert code == 0
    assert again.calls == []
    assert "Every sample finding already has an answer." in capsys.readouterr().out
    assert load_classified(output) == written


def test_live_command_classifies_every_finding_when_the_corpus_has_no_answers(
    tmp_path: Path, at_root: None
) -> None:
    code, output, transport = _run(
        tmp_path,
        "--live",
        "--corpus-answers",
        str(tmp_path / "absent.json"),
        env={LIVE_FLAG: "1"},
    )
    assert code == 0
    assert len(transport.calls) == 23
    assert len(load_classified(output).classifications) == 23


def test_live_command_stops_at_its_budget_and_keeps_what_it_paid_for(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at_root: None
) -> None:
    transport = FakeTransport(prompt_tokens=300_000)
    code, output, _ = _run(
        tmp_path, "--live", "--budget-usd", "0.05", env={LIVE_FLAG: "1"}, transport=transport
    )
    printed = capsys.readouterr().out
    assert code == 1
    assert len(transport.calls) == 1
    written = load_classified(output)
    assert len(written.classifications) == 17
    assert written.cost_usd == pytest.approx(PRICES["gpt-4o"].cost(300_000, 60))
    assert "stopped at the budget with 6 not attempted" in printed
    assert "enforced budget: $0.05" in printed


def test_live_command_keeps_paid_answers_when_the_run_is_cut_short(
    tmp_path: Path, at_root: None
) -> None:
    class _Dies(FakeTransport):
        def complete_with_usage(
            self, prompt: str, *, model: str, max_output_tokens: int | None = None
        ) -> Completion:
            if len(self.calls) == 3:
                raise KeyboardInterrupt
            return super().complete_with_usage(
                prompt, model=model, max_output_tokens=max_output_tokens
            )

    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "--live", env={LIVE_FLAG: "1"}, transport=_Dies())
    written = load_classified(tmp_path / "answers.json")
    assert len(written.classifications) == 19
    assert sum(record.calls for record in written.usage) == 3
    # The next run carries on from there.
    code, output, resumed = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    assert code == 0
    assert len(resumed.calls) == 4
    final = load_classified(output)
    assert len(final.classifications) == 23
    assert sum(record.calls for record in final.usage) == 7


def test_live_command_reports_failures_and_exits_non_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at_root: None
) -> None:
    code, output, _ = _run(
        tmp_path, "--live", "--budget-usd", "5", env={LIVE_FLAG: "1"}, transport=FakeTransport("no")
    )
    printed = capsys.readouterr().out
    assert code == 1
    assert len(load_classified(output).classifications) == 16
    assert printed.count("  failed: ") == 7


def test_live_command_sends_every_prompt_through_the_path_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    at_root: None,
) -> None:
    # Treat a directory every prompt names as one of this machine's.
    monkeypatch.setattr("llm.corpus_classifier.local_directories", lambda: ("website/samples",))
    code, output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    assert code == 2
    assert transport.calls == []
    assert "a prompt names a directory of this machine" in capsys.readouterr().err
    assert len(load_classified(output).classifications) == 13 if output.exists() else True


@pytest.mark.parametrize("budget", ["0", "-1", "5.01", "nan"])
def test_command_refuses_a_budget_outside_the_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], budget: str
) -> None:
    code, output, transport = _run(tmp_path, "--budget-usd", budget)
    assert code == 2
    assert transport.calls == []
    assert not output.exists()
    assert "budget must be above 0" in capsys.readouterr().err


def test_command_reports_a_folder_with_no_samples(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, _ = _run(tmp_path, "--samples", str(tmp_path / "absent"))
    assert code == 2
    assert not output.exists()
    assert "is not a directory" in capsys.readouterr().err


def test_command_reports_a_stored_file_it_cannot_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "answers.json").write_text('{"generated_on": "x"}', encoding="utf-8")
    code, _output, _ = _run(tmp_path, "--refresh")
    assert code == 2
    assert "invalid stored classifications" in capsys.readouterr().err


# --- The published file ------------------------------------------------------------------


def test_published_answers_are_up_to_date(
    samples: list[PlannedSink], corpus: list[PlannedSink], stored: ClassifiedFindings
) -> None:
    from_corpus = corpus_answers(samples, corpus, load_classified(CORPUS_ANSWERS))
    assert refresh(stored, samples, from_corpus, today="2099-01-01") == stored, REFRESH
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_classified(stored), REFRESH


def test_every_sample_finding_has_a_published_answer_for_the_source_it_quotes(
    samples: list[PlannedSink], stored: ClassifiedFindings
) -> None:
    assert pending_samples(stored, samples) == []
    assert [entry.finding_id for entry in stored.classifications] == [
        item.finding_id for item in samples
    ]
    for item, entry in zip(samples, stored.classifications, strict=True):
        assert entry.context_sha256 == context_digest(str(item.sink["context_window"]))
        assert entry.rationale and entry.migration_guidance
        assert entry.model in PRICES


def test_published_difficulties_are_the_scanner_s_wherever_it_settles_one(
    samples: list[PlannedSink], stored: ClassifiedFindings
) -> None:
    by_signer = 0
    for item, entry in zip(samples, stored.classifications, strict=True):
        # No published difficulty of a sample is a model's estimate.
        assert entry.difficulty_by is DifficultySource.SCANNER
        assert (entry.migration_difficulty, entry.difficulty_reason) == sink_difficulty(item.sink)
        settled = SETTLED_DIFFICULTY.get(_support(item))
        if settled is None:
            assert _support(item) is SignerSupport.NOT_APPLICABLE
            assert entry.difficulty_reason in SETTLED_WITHOUT_SIGNER_REASONS.values()
        else:
            by_signer += 1
            assert entry.migration_difficulty is settled
            assert entry.difficulty_reason == SETTLED_DIFFICULTY_REASONS[_support(item)]
    assert by_signer == 10
    assert len(stored.classifications) == 23
    assert Counter(entry.migration_difficulty.value for entry in stored.classifications) == {
        "HIGH": 10,
        "MEDIUM": 7,
        "LOW": 4,
        "UNKNOWN": 2,
    }


def test_published_answers_agree_with_the_findings_page_on_the_same_line(
    samples: list[PlannedSink], corpus: list[PlannedSink], stored: ClassifiedFindings
) -> None:
    corpus_stored = load_classified(CORPUS_ANSWERS)
    from_corpus = corpus_answers(samples, corpus, corpus_stored)
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    answers = {entry.finding_id: entry for entry in corpus_stored.classifications}
    # The same quoted source is not enough to tell two findings apart: the three in
    # Groth16Verifier.sol quote the whole file. The line and the pattern are compared too.
    tracked_by_place = {
        (
            context_digest(str(item.sink["context_window"])),
            item.sink["line_number"],
            item.sink["matched_pattern"],
        ): answers[item.finding_id]
        for item in corpus
        if item.finding_id in answers
    }
    places = {item.finding_id: item.sink for item in samples}
    assert len(from_corpus) == 16
    for name, taken in from_corpus.items():
        assert by_id[name] == taken
        place = places[name]
        tracked = tracked_by_place[
            (taken.context_sha256, place["line_number"], place["matched_pattern"])
        ]
        for field in ("usage_category", "rationale", "migration_guidance", "model"):
            assert getattr(by_id[name], field) == getattr(tracked, field)
        assert by_id[name].migration_difficulty is tracked.migration_difficulty
        assert by_id[name].difficulty_by is tracked.difficulty_by


def test_published_file_records_what_its_run_cost(stored: ClassifiedFindings) -> None:
    # The day of the last refresh: six samples took corpus answers rewritten then (issue #244).
    assert stored.generated_on == "2026-12-30"
    # 10 calls classified the 7 findings ($0.0098). 9 more wrote their guidance, 1 rewrote
    # the guidance of the key-only check the scanner read (issue #228), and 2 rewrote it
    # again after the note on a token's own permit changed, once in each run (issue #234).
    # 4 rewrote the guidance of the lines that check no signer, once the scanner settled
    # their difficulty (issue #238).
    assert {record.model: record.calls for record in stored.usage} == {
        "gpt-4o": 6 + 9 + 1 + 2 + 4,
        "gpt-4o-mini": 4,
    }
    assert stored.cost_usd == 0.057352
    assert round(0.036472 - 0.0098, 4) == 0.0267
    assert round(0.040052 - 0.036472, 4) == 0.0036
    assert round(0.047402 - 0.040052, 6) == round(0.003728 + 0.003622, 6)
    assert round(stored.cost_usd - 0.047402, 4) == 0.01
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "The other 7 were classified on 23 December 2026 in 10 calls for $0.0098." in readme
    assert "Their guidance was written the same day in 9 more calls for $0.0267." in readme
    assert "One of those texts was rewritten on 26 December in 1 call for $0.0036" in readme
    assert "again on 27 December in 2 calls, for $0.0037 and $0.0036, after the note" in readme
    assert "Four were rewritten the same day in 4 calls for $0.0100, after the scanner" in readme
    assert "16 of the 23 sample findings are also findings of the tracked corpus" in readme


def test_published_file_round_trips_and_names_no_local_path(stored: ClassifiedFindings) -> None:
    text = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    assert ClassifiedFindings.model_validate_json(stored.model_dump_json()) == stored
    assert str(Path.home()) not in text
    assert str(REPO_ROOT) not in text
    assert DEFAULT_OUTPUT == REPO_ROOT / "website" / "data" / "sample_classifications.json"


def test_write_then_load_gives_the_same_file(tmp_path: Path, stored: ClassifiedFindings) -> None:
    path = tmp_path / "nested" / "answers.json"
    write_classified(stored, path)
    assert load_classified(path) == stored


# --- Boundaries --------------------------------------------------------------------------


def test_the_scan_of_the_samples_imports_no_model_code() -> None:
    text = (REPO_ROOT / "src" / "pipeline" / "sample_scans.py").read_text(encoding="utf-8")
    assert "import llm" not in text and "from llm" not in text
    for path in (REPO_ROOT / "src" / "scanner").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert "sample_classifier" not in source, path.name


def test_readme_names_the_commands() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "python -m llm.sample_classifier --refresh\n" in readme
    assert (
        "PQC_LIVE_LLM_CLASSIFY=1 python -m llm.sample_classifier --live --budget-usd 0.25\n"
        in readme
    )
    assert "`website/data/sample_classifications.json`" in readme
