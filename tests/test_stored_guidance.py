"""Writing the guidance of the stored classifications, with a fake model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from corpus.index import FindingsIndex, load_findings_index
from llm import stored_guidance
from llm.classifier import Completion, ModelRouterConfig
from llm.corpus_classifier import (
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    MAX_GUIDANCE_NOTES,
    MAX_MODEL_NAME_CHARS,
    ClassifiedFindings,
    CorpusClassificationError,
    LocalPathError,
    PlannedSink,
    RunOutcome,
    StoredClassification,
    StoredModelUsage,
    add_usage,
    load_classified,
    merge_run,
    plan_sinks,
    prune,
    settle,
    write_classified,
)
from llm.corpus_classifier import DEFAULT_OUTPUT as CORPUS_ANSWERS
from llm.guidance import (
    DEFAULT_GUIDANCE_ATTEMPTS,
    GUIDANCE_PROMPT_OPENING,
    MAX_GUIDANCE_CHARS,
    check_guidance,
    guidance_prompt_digest,
    notes_shown,
    schemes_named,
    standards_named,
)
from llm.metered import PRICES, MeteredClient, ModelPrice, ModelUsage
from llm.reference_notes import load_reference_notes
from llm.sample_classifier import DEFAULT_OUTPUT as SAMPLE_ANSWERS
from llm.sample_classifier import add_run, corpus_answers, plan_sample_sinks, refresh
from llm.stored_guidance import (
    DEFAULT_GUIDANCE_BUDGET_USD,
    LIVE_FLAG,
    GuidanceOutcome,
    apply_guidance,
    current_digest,
    estimate_guidance,
    is_current,
    main,
    out_of_date,
    stored_finding,
    usage_since,
    write_stored_guidance,
)
from schemas.audit_schema import (
    SETTLED_WITHOUT_SIGNER_REASONS,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    settled_difficulty,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DIGEST = "a" * 64
PROMPT_DIGEST = "b" * 64
NEUTRAL = "Signers move to an account contract that is asked for its own check, on another scheme."


class FakeTransport:
    """Answer every guidance prompt with one text and record what was sent."""

    def __init__(self, text: str = NEUTRAL, *, prompt_tokens: int = 1_000) -> None:
        self.text = text
        self.prompt_tokens = prompt_tokens
        self.calls: list[tuple[str, str]] = []

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        self.calls.append((model, prompt))
        return Completion(
            text=json.dumps({"migration_guidance": self.text}),
            prompt_tokens=self.prompt_tokens,
            completion_tokens=100,
        )


@pytest.fixture(scope="module")
def index() -> FindingsIndex:
    return load_findings_index(DEFAULT_INDEX)


@pytest.fixture(scope="module")
def planned(index: FindingsIndex) -> list[PlannedSink]:
    return plan_sinks(DEFAULT_MANIFEST, index)


@pytest.fixture(scope="module")
def samples() -> list[PlannedSink]:
    return plan_sample_sinks()


@pytest.fixture(scope="module")
def published() -> ClassifiedFindings:
    return load_classified(CORPUS_ANSWERS)


@pytest.fixture(scope="module")
def published_samples() -> ClassifiedFindings:
    return load_classified(SAMPLE_ANSWERS)


def _without_guidance(stored: ClassifiedFindings) -> ClassifiedFindings:
    """Return the file as a classification run leaves it: no guidance step has written."""
    return ClassifiedFindings.model_validate(
        {
            **stored.model_dump(),
            "guidance_written_on": "",
            "classifications": [
                {
                    **entry.model_dump(),
                    "migration_guidance": "What the classification call wrote.",
                    "guidance_model": "",
                    "guidance_prompt_sha256": "",
                    "guidance_note_ids": [],
                }
                for entry in stored.classifications
            ],
        }
    )


@pytest.fixture(scope="module")
def bare(published: ClassifiedFindings) -> ClassifiedFindings:
    return _without_guidance(published)


# --- The stored fields -------------------------------------------------------------------


def _stored(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "finding_id": "demo:rev:Demo.sol:5:ecrecover",
        "context_sha256": DIGEST,
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "difficulty_by": "MODEL",
        "rationale": "Recovers the signer.",
        "migration_guidance": "Accept a contract signer.",
        "model": "gpt-4o-mini",
        "guidance_model": "gpt-4o",
        "guidance_prompt_sha256": PROMPT_DIGEST,
        "guidance_note_ids": ["note-ecrecover-auth", "note-signer-key-only"],
    }
    payload.update(overrides)
    return payload


def test_a_classification_with_guidance_fields_round_trips_through_json() -> None:
    stored = StoredClassification.model_validate(_stored())
    assert StoredClassification.model_validate_json(stored.model_dump_json()) == stored
    assert stored.guidance_model == "gpt-4o"


def test_the_guidance_fields_may_all_be_omitted() -> None:
    payload = _stored()
    for name in ("guidance_model", "guidance_prompt_sha256", "guidance_note_ids"):
        del payload[name]
    stored = StoredClassification.model_validate(payload)
    assert (stored.guidance_model, stored.guidance_prompt_sha256, stored.guidance_note_ids) == (
        "",
        "",
        [],
    )


def test_guidance_may_be_written_from_no_notes_and_at_the_limits() -> None:
    assert (
        StoredClassification.model_validate(_stored(guidance_note_ids=[])).guidance_note_ids == []
    )
    ids = [f"note-n{number}" for number in range(MAX_GUIDANCE_NOTES)]
    stored = StoredClassification.model_validate(
        _stored(guidance_note_ids=ids, guidance_model="m" * MAX_MODEL_NAME_CHARS)
    )
    assert len(stored.guidance_note_ids) == MAX_GUIDANCE_NOTES


@pytest.mark.parametrize(
    "overrides",
    [
        # The three are given together.
        {"guidance_model": ""},
        {"guidance_model": "", "guidance_note_ids": []},
        {"guidance_model": "", "guidance_prompt_sha256": ""},
        {"guidance_prompt_sha256": ""},
        {"guidance_model": None},
        {"guidance_model": "gpt 4o"},
        {"guidance_model": "<b>gpt</b>"},
        {"guidance_model": "-gpt"},
        {"guidance_model": "gpt-4o\n"},
        {"guidance_model": "m" * (MAX_MODEL_NAME_CHARS + 1)},
        {"guidance_prompt_sha256": "b" * 63},
        {"guidance_prompt_sha256": "b" * 65},
        {"guidance_prompt_sha256": "B" * 64},
        {"guidance_prompt_sha256": "g" * 64},
        {"guidance_prompt_sha256": PROMPT_DIGEST + "\n"},
        {"guidance_prompt_sha256": None},
        {"guidance_note_ids": ["ecrecover-auth"]},
        {"guidance_note_ids": ["note-Ecrecover"]},
        {"guidance_note_ids": ["note-a", "note-a"]},
        {"guidance_note_ids": ["note-a<script>"]},
        {"guidance_note_ids": [f"note-n{number}" for number in range(MAX_GUIDANCE_NOTES + 1)]},
        {"guidance_note_ids": "note-a"},
        {"guidance_note_ids": None},
        # Guidance a model wrote is not empty.
        {"migration_guidance": ""},
    ],
)
def test_a_classification_refuses_bad_guidance_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        StoredClassification.model_validate(_stored(**overrides))


def _file(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "generated_on": "2026-12-12",
        "guidance_written_on": "2026-12-23",
        "classifications": [_stored()],
    }
    payload.update(overrides)
    return payload


def test_a_file_s_guidance_day_round_trips_and_may_be_omitted() -> None:
    stored = ClassifiedFindings.model_validate(_file())
    assert ClassifiedFindings.model_validate_json(stored.model_dump_json()) == stored
    payload = _file()
    del payload["guidance_written_on"]
    assert ClassifiedFindings.model_validate(payload).guidance_written_on == ""


@pytest.mark.parametrize("value", ["23 December 2026", "2026-12-32", "2026-1-5", "today", None, 5])
def test_a_file_refuses_a_guidance_day_that_is_not_a_date(value: object) -> None:
    with pytest.raises(ValidationError):
        ClassifiedFindings.model_validate(_file(guidance_written_on=value))


def test_add_usage_adds_a_run_to_the_stored_records_in_order_of_model() -> None:
    stored = [
        StoredModelUsage(
            model="gpt-4o", calls=2, prompt_tokens=10, completion_tokens=4, cost_usd=0.01
        )
    ]
    spent = {
        "gpt-4o": ModelUsage(calls=1, prompt_tokens=5, completion_tokens=1, cost_usd=0.0050004),
        "a-small-model": ModelUsage(calls=3, prompt_tokens=7, completion_tokens=2, cost_usd=0.001),
    }
    records = add_usage(stored, spent)
    assert [record.model for record in records] == ["a-small-model", "gpt-4o"]
    assert records[1] == StoredModelUsage(
        model="gpt-4o", calls=3, prompt_tokens=15, completion_tokens=5, cost_usd=0.015
    )
    assert add_usage(stored, {}) == stored
    assert add_usage([], {}) == []
    # The stored records are not changed in place.
    assert stored[0].calls == 2


def test_other_passes_over_a_stored_file_keep_its_guidance(
    published: ClassifiedFindings,
    planned: list[PlannedSink],
    index: FindingsIndex,
    samples: list[PlannedSink],
    published_samples: ClassifiedFindings,
) -> None:
    assert published.guidance_written_on == "2026-12-30"
    assert prune(published, index) == published
    assert settle(published, planned) == published
    merged = merge_run(published, RunOutcome(), {}, index=index, today="2027-01-01")
    assert merged.guidance_written_on == "2026-12-30"
    assert merged.classifications == published.classifications
    assert (
        merge_run(None, RunOutcome(), {}, index=index, today="2027-01-01").guidance_written_on == ""
    )
    taken = corpus_answers(samples, planned, published)
    again = refresh(published_samples, samples, taken, today="2027-01-01")
    assert again == published_samples
    assert refresh(None, samples, taken, today="2027-01-01").guidance_written_on == ""
    added = add_run(published_samples, RunOutcome(), {}, samples, today="2027-01-01")
    assert added == published_samples


# --- What is out of date -----------------------------------------------------------------


def test_stored_finding_is_the_scanner_s_sink_with_the_stored_labels(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    by_id = {entry.finding_id: entry for entry in published.classifications}
    for item in planned:
        entry = by_id[item.finding_id]
        finding = stored_finding(item, entry)
        assert finding.usage_category is entry.usage_category
        assert finding.migration_difficulty is entry.migration_difficulty
        assert finding.context_window == item.sink["context_window"]
        assert finding.line_number == item.sink["line_number"]
        assert finding.signer_support.value == item.sink["signer_support"]


def test_current_digest_is_of_today_s_prompt_with_today_s_notes(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    entry = published.classifications[0]
    finding = stored_finding(planned[0], entry)
    assert current_digest(planned[0], entry) == guidance_prompt_digest(
        finding, notes_shown(finding)
    )


def test_a_classification_the_guidance_step_has_not_written_for_is_out_of_date(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    assert out_of_date(bare, planned) == planned
    assert not is_current(planned[0], bare.classifications[0])


def test_a_sink_with_no_stored_classification_is_not_out_of_date(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    fewer = ClassifiedFindings.model_validate(
        {**published.model_dump(), "classifications": published.model_dump()["classifications"][:3]}
    )
    assert out_of_date(fewer, planned) == []
    assert out_of_date(ClassifiedFindings(generated_on="2026-12-12"), planned) == []


def test_guidance_is_out_of_date_when_its_prompt_has_changed(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    changed = published.model_dump()
    changed["classifications"][0]["guidance_prompt_sha256"] = PROMPT_DIGEST
    stored = ClassifiedFindings.model_validate(changed)
    assert out_of_date(stored, planned) == [planned[0]]


def test_guidance_is_out_of_date_when_a_note_it_was_shown_changes(
    planned: list[PlannedSink],
    published: ClassifiedFindings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reworded(finding: CryptographicFinding) -> list[Any]:
        return [
            note.model_copy(update={"text": note.text + " And one more fact."})
            if note.note_id == "note-signer-key-only"
            else note
            for note in notes_shown(finding)
        ]

    monkeypatch.setattr(stored_guidance, "notes_shown", reworded)
    stale = {item.finding_id for item in out_of_date(published, planned)}
    shown = {
        entry.finding_id
        for entry in published.classifications
        if "note-signer-key-only" in entry.guidance_note_ids
    }
    assert stale == shown and len(shown) >= 5


def test_guidance_is_out_of_date_when_its_text_fails_today_s_checks(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    changed = published.model_dump()
    changed["classifications"][0]["migration_guidance"] = "Move to Falcon, as EIP-9999 says."
    stored = ClassifiedFindings.model_validate(changed)
    assert out_of_date(stored, planned) == [planned[0]]
    # The scanner settles that the first finding depends on its callers.
    assert settled_difficulty(SignerSupport(str(planned[0].sink["signer_support"]))) is (
        MigrationDifficulty.UNKNOWN
    )
    changed["classifications"][0]["migration_guidance"] = "This code does not have to change."
    assert out_of_date(ClassifiedFindings.model_validate(changed), planned) == [planned[0]]


# --- The estimate ------------------------------------------------------------------------


def test_estimate_counts_one_call_a_finding_and_a_ceiling_of_every_attempt(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    estimate = estimate_guidance(planned, bare, model="gpt-4o")
    assert estimate.finding_count == len(planned) == 45
    assert estimate.model == "gpt-4o"
    assert estimate.ceiling_calls == DEFAULT_GUIDANCE_ATTEMPTS * 45 == 135
    assert 0 < estimate.one_call_usd < DEFAULT_GUIDANCE_BUDGET_USD
    assert DEFAULT_GUIDANCE_ATTEMPTS * estimate.one_call_usd < estimate.ceiling_usd < 1.50
    one = estimate_guidance(planned, bare, model="gpt-4o", max_attempts=1)
    assert one.ceiling_calls == 45 and one.ceiling_usd > one.one_call_usd


def test_estimate_of_nothing_is_zero(bare: ClassifiedFindings) -> None:
    estimate = estimate_guidance([], bare, model="gpt-4o")
    assert (estimate.finding_count, estimate.one_call_usd, estimate.ceiling_usd) == (0, 0.0, 0.0)
    assert estimate.ceiling_calls == 0


def test_estimate_uses_the_prices_it_is_given(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    double = {"gpt-4o": ModelPrice(input_per_million=5.0, output_per_million=20.0)}
    assert estimate_guidance(planned, bare, model="gpt-4o", prices=double).one_call_usd == (
        pytest.approx(2 * estimate_guidance(planned, bare, model="gpt-4o").one_call_usd)
    )
    assert PRICES["gpt-4o"].input_per_million == 2.5


def test_estimate_refuses_a_model_with_no_recorded_price(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    with pytest.raises(CorpusClassificationError, match="no price is recorded for model 'other'"):
        estimate_guidance(planned, bare, model="other")


# --- A pass ------------------------------------------------------------------------------


def test_a_pass_writes_guidance_and_records_what_it_was_written_from(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    transport = FakeTransport()
    outcome = write_stored_guidance(planned[:4], bare, MeteredClient(transport, budget_usd=1.0))
    assert (outcome.failures, outcome.not_attempted, outcome.stopped_for_budget) == ([], [], False)
    assert [entry.finding_id for entry in outcome.written] == [
        item.finding_id for item in planned[:4]
    ]
    assert len(transport.calls) == 4
    for (model, prompt), item, before, after in zip(
        transport.calls, planned[:4], bare.classifications[:4], outcome.written, strict=True
    ):
        assert model == "gpt-4o"
        assert prompt.startswith(GUIDANCE_PROMPT_OPENING)
        assert str(Path.home()) not in prompt and str(REPO_ROOT) not in prompt
        assert after.migration_guidance == NEUTRAL
        assert after.guidance_model == "gpt-4o"
        assert after.guidance_prompt_sha256 == current_digest(item, before)
        assert after.guidance_note_ids
        kept = {
            "migration_guidance",
            "guidance_model",
            "guidance_prompt_sha256",
            "guidance_note_ids",
        }
        assert after.model_dump(exclude=kept) == before.model_dump(exclude=kept)
        assert is_current(item, after)


def test_a_pass_writes_with_the_reasoning_model_of_the_router_it_is_given(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    transport = FakeTransport()
    router = ModelRouterConfig(fast_model="gpt-4o", reasoning_model="gpt-4o-mini")
    outcome = write_stored_guidance(
        planned[:2], bare, MeteredClient(transport, budget_usd=1.0), router=router
    )
    assert {model for model, _ in transport.calls} == {"gpt-4o-mini"}
    assert {entry.guidance_model for entry in outcome.written} == {"gpt-4o-mini"}


def test_a_pass_records_a_finding_with_no_acceptable_guidance_and_goes_on(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    class RefusedOnce(FakeTransport):
        def complete_with_usage(
            self, prompt: str, *, model: str, max_output_tokens: int | None = None
        ) -> Completion:
            done = super().complete_with_usage(prompt, model=model)
            if len(self.calls) <= DEFAULT_GUIDANCE_ATTEMPTS:
                return Completion(text="no json", prompt_tokens=10, completion_tokens=2)
            return done

    transport = RefusedOnce()
    outcome = write_stored_guidance(planned[:3], bare, MeteredClient(transport, budget_usd=1.0))
    assert [finding_id for finding_id, _ in outcome.failures] == [planned[0].finding_id]
    assert outcome.failures[0][1].startswith("GuidanceError: no acceptable guidance after 3")
    assert [entry.finding_id for entry in outcome.written] == [
        item.finding_id for item in planned[1:3]
    ]
    assert len(transport.calls) == DEFAULT_GUIDANCE_ATTEMPTS + 2


def test_a_pass_stops_at_the_budget_and_keeps_what_it_has(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    transport = FakeTransport(prompt_tokens=4_000)
    client = MeteredClient(transport, budget_usd=0.05)
    outcome = write_stored_guidance(planned[:10], bare, client)
    assert outcome.stopped_for_budget
    assert 0 < len(outcome.written) < 10
    assert outcome.not_attempted == [item.finding_id for item in planned[len(outcome.written) : 10]]
    assert client.spent_usd <= 0.05


def test_a_pass_calls_the_checkpoint_after_every_finding(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    seen: list[int] = []
    write_stored_guidance(
        planned[:3],
        bare,
        MeteredClient(FakeTransport(), budget_usd=1.0),
        checkpoint=lambda outcome: seen.append(len(outcome.written)),
    )
    assert seen == [1, 2, 3]


def test_a_pass_refuses_a_sink_with_no_stored_classification(
    planned: list[PlannedSink],
) -> None:
    transport = FakeTransport()
    with pytest.raises(CorpusClassificationError, match="no stored classification for"):
        write_stored_guidance(
            planned[:1],
            ClassifiedFindings(generated_on="2026-12-12"),
            MeteredClient(transport, budget_usd=1.0),
        )
    assert transport.calls == []


def test_a_pass_refuses_a_sink_whose_path_is_not_repository_relative(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    absolute = PlannedSink(
        finding_id=planned[0].finding_id,
        sink={**planned[0].sink, "file_path": "/etc/passwd"},
        model=planned[0].model,
    )
    transport = FakeTransport()
    with pytest.raises(LocalPathError):
        write_stored_guidance([absolute], bare, MeteredClient(transport, budget_usd=1.0))
    assert transport.calls == []


def test_a_pass_stores_model_text_as_one_plain_line(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    spaced = NEUTRAL.replace(" account", "\n\taccount")
    outcome = write_stored_guidance(
        planned[:1], bare, MeteredClient(FakeTransport(spaced), budget_usd=1.0)
    )
    assert outcome.written[0].migration_guidance == NEUTRAL
    hidden = write_stored_guidance(
        planned[:1], bare, MeteredClient(FakeTransport(NEUTRAL + "\u202e"), budget_usd=1.0)
    )
    assert hidden.written == [] and len(hidden.failures) == 1


# --- Applying a pass ---------------------------------------------------------------------


def test_apply_puts_the_written_guidance_in_place_and_adds_what_was_spent(
    planned: list[PlannedSink], bare: ClassifiedFindings
) -> None:
    client = MeteredClient(FakeTransport(), budget_usd=1.0)
    outcome = write_stored_guidance(planned[1:3], bare, client)
    updated = apply_guidance(bare, outcome, client.usage, today="2027-01-02")
    assert updated.generated_on == bare.generated_on == "2026-12-12"
    assert updated.guidance_written_on == "2027-01-02"
    assert [entry.finding_id for entry in updated.classifications] == [
        entry.finding_id for entry in bare.classifications
    ]
    assert updated.classifications[0] == bare.classifications[0]
    assert updated.classifications[1:3] == outcome.written
    assert updated.classifications[3:] == bare.classifications[3:]
    calls = {record.model: record.calls for record in updated.usage}
    before = {record.model: record.calls for record in bare.usage}
    assert calls["gpt-4o"] == before["gpt-4o"] + 2
    assert calls["gpt-4o-mini"] == before["gpt-4o-mini"]
    assert updated.cost_usd == pytest.approx(bare.cost_usd + client.spent_usd, abs=1e-6)
    assert ClassifiedFindings.model_validate_json(updated.model_dump_json()) == updated


def test_apply_keeps_the_guidance_day_when_nothing_was_written(
    published: ClassifiedFindings,
) -> None:
    assert apply_guidance(published, GuidanceOutcome(), {}, today="2027-01-02") == published


def test_usage_since_is_what_was_spent_between_two_readings() -> None:
    before = {"gpt-4o": ModelUsage(calls=2, prompt_tokens=10, completion_tokens=4, cost_usd=0.01)}
    now = {
        "gpt-4o": ModelUsage(calls=5, prompt_tokens=25, completion_tokens=9, cost_usd=0.04),
        "gpt-4o-mini": ModelUsage(calls=1, prompt_tokens=3, completion_tokens=1, cost_usd=0.001),
    }
    spent = usage_since(now, before)
    assert spent["gpt-4o"].calls == 3
    assert spent["gpt-4o"].prompt_tokens == 15 and spent["gpt-4o"].completion_tokens == 5
    assert spent["gpt-4o"].cost_usd == pytest.approx(0.03)
    assert spent["gpt-4o-mini"].calls == 1
    assert usage_since(now, now) == {}
    assert usage_since({}, {}) == {}


# --- The command -------------------------------------------------------------------------


@pytest.fixture
def copies(
    tmp_path: Path, bare: ClassifiedFindings, published_samples: ClassifiedFindings
) -> tuple[Path, Path]:
    corpus_path = tmp_path / "classified_findings.json"
    sample_path = tmp_path / "sample_classifications.json"
    write_classified(bare, corpus_path)
    write_classified(_without_guidance(published_samples), sample_path)
    return corpus_path, sample_path


def _args(copies: tuple[Path, Path], *more: str) -> list[str]:
    return ["--corpus-answers", str(copies[0]), "--sample-answers", str(copies[1]), *more]


def test_command_without_live_prints_the_estimate_and_makes_no_call(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    before = [path.read_text(encoding="utf-8") for path in copies]
    transport = FakeTransport()
    assert main(_args(copies), env={LIVE_FLAG: "1"}, transport=transport) == 0
    out = capsys.readouterr().out
    assert "classified_findings.json: 45 findings have out-of-date guidance" in out
    assert "one call per finding to gpt-4o: 45 calls" in out
    assert "ceiling with every retry: 135 calls" in out
    # 16 sample findings take the corpus answer, so 7 are the samples' own.
    assert "sample_classifications.json: 7 findings have out-of-date guidance" in out
    assert "enforced budget: $0.50" in out
    assert f"No call was made. Pass --live with {LIVE_FLAG}=1 to run it." in out
    assert transport.calls == []
    assert [path.read_text(encoding="utf-8") for path in copies] == before


@pytest.mark.parametrize(
    "env", [{}, {LIVE_FLAG: "0"}, {LIVE_FLAG: "true"}, {"PQC_LIVE_LLM_CLASSIFY": "1"}]
)
def test_command_needs_both_switches_for_a_live_run(
    copies: tuple[Path, Path], env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    transport = FakeTransport()
    assert main(_args(copies, "--live"), env=env, transport=transport) == 2
    assert f"A live run requires {LIVE_FLAG}=1." in capsys.readouterr().err
    assert transport.calls == []


def test_command_writes_both_files_and_the_samples_take_the_corpus_guidance(
    copies: tuple[Path, Path],
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    capsys: pytest.CaptureFixture[str],
) -> None:
    transport = FakeTransport()
    code = main(
        _args(copies, "--live"), env={LIVE_FLAG: "1"}, transport=transport, today="2027-01-02"
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "classified_findings.json: wrote guidance for 45 findings in 45 calls" in out
    assert "sample_classifications.json: wrote guidance for 7 findings in 7 calls" in out
    assert "Total: 52 calls" in out
    assert len(transport.calls) == 52
    assert {model for model, _ in transport.calls} == {"gpt-4o"}

    corpus, sample = load_classified(copies[0]), load_classified(copies[1])
    assert corpus.generated_on == "2026-12-12"
    assert corpus.guidance_written_on == sample.guidance_written_on == "2027-01-02"
    assert out_of_date(corpus, planned) == [] and out_of_date(sample, samples) == []
    assert all(entry.guidance_model == "gpt-4o" for entry in corpus.classifications)
    assert len(sample.classifications) == 23
    by_text = {entry.guidance_prompt_sha256 for entry in corpus.classifications}
    shared = [entry for entry in sample.classifications if entry.guidance_prompt_sha256 in by_text]
    assert len(shared) == 16
    # What the pass spent is recorded in the file it was spent on.
    corpus_before = sum(record.calls for record in load_classified(CORPUS_ANSWERS).usage)
    assert sum(record.calls for record in corpus.usage) > 0
    assert corpus_before > 0

    # A second run finds nothing to write and makes no call.
    again = FakeTransport()
    assert main(_args(copies, "--live"), env={LIVE_FLAG: "1"}, transport=again) == 0
    assert again.calls == []
    assert "wrote guidance for 0 findings in 0 calls" in capsys.readouterr().out
    assert load_classified(copies[0]) == corpus


def test_command_adds_each_pass_s_calls_to_its_own_file(
    copies: tuple[Path, Path], bare: ClassifiedFindings, published_samples: ClassifiedFindings
) -> None:
    assert main(_args(copies, "--live"), env={LIVE_FLAG: "1"}, transport=FakeTransport()) == 0

    def calls(stored: ClassifiedFindings) -> int:
        return sum(record.calls for record in stored.usage)

    assert calls(load_classified(copies[0])) == calls(bare) + 45
    assert calls(load_classified(copies[1])) == calls(published_samples) + 7


def test_command_reports_a_finding_it_could_not_write_for_and_exits_one(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    transport = FakeTransport("The scanner says that nothing has to be done about this line.")
    assert (
        main(
            _args(copies, "--live", "--budget-usd", "2.00"),
            env={LIVE_FLAG: "1"},
            transport=transport,
        )
        == 1
    )
    out = capsys.readouterr().out
    assert "wrote guidance for 0 findings" in out
    assert "failed: " in out and "it mentions the scanner, the classifier or the notes" in out
    # Every finding of both files was tried the allowed number of times.
    assert len(transport.calls) == DEFAULT_GUIDANCE_ATTEMPTS * (45 + 23)
    assert all(not entry.guidance_model for entry in load_classified(copies[0]).classifications)


def test_command_stops_at_the_budget_and_keeps_what_it_paid_for(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    calls_before = sum(record.calls for path in copies for record in load_classified(path).usage)
    transport = FakeTransport(prompt_tokens=4_000)
    code = main(
        _args(copies, "--live", "--budget-usd", "0.05"), env={LIVE_FLAG: "1"}, transport=transport
    )
    assert code == 1
    assert "stopped at the budget with" in capsys.readouterr().out
    corpus = load_classified(copies[0])
    written = [entry for entry in corpus.classifications if entry.guidance_model]
    # A shorter sample prompt can still fit in what is left, so a call or two may follow.
    assert 0 < len(written) <= len(transport.calls) < 45
    # Every call that was paid for is recorded in one of the two files.
    recorded = sum(record.calls for path in copies for record in load_classified(path).usage)
    assert recorded == calls_before + len(transport.calls)


@pytest.mark.parametrize("budget", ["0", "-1", "5.01", "nan"])
def test_command_refuses_a_budget_that_is_not_allowed(
    copies: tuple[Path, Path], budget: str, capsys: pytest.CaptureFixture[str]
) -> None:
    transport = FakeTransport()
    assert (
        main(
            _args(copies, "--live", "--budget-usd", budget),
            env={LIVE_FLAG: "1"},
            transport=transport,
        )
        == 2
    )
    assert capsys.readouterr().err
    assert transport.calls == []


def test_command_reports_a_missing_or_invalid_stored_file(
    tmp_path: Path, copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "none.json"
    assert main(["--corpus-answers", str(missing), "--sample-answers", str(copies[1])]) == 2
    assert "stored classifications do not exist: none.json" in capsys.readouterr().err
    copies[1].write_text("{}", encoding="utf-8")
    assert main(_args(copies)) == 2
    assert "invalid stored classifications" in capsys.readouterr().err


def test_command_refuses_a_guidance_model_with_no_recorded_price(
    copies: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("LLM_REASONING_MODEL", "some-unpriced-model")
    transport = FakeTransport()
    code = main(_args(copies, "--live"), env={LIVE_FLAG: "1"}, transport=transport)
    assert code == 2
    assert "no price is recorded" in capsys.readouterr().err
    assert transport.calls == []


# --- The published files -----------------------------------------------------------------


def test_every_published_guidance_is_current(
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    published: ClassifiedFindings,
    published_samples: ClassifiedFindings,
) -> None:
    """Fails when a note, the prompt or a check changes without the guidance being rewritten.

    Rewrite it with: PQC_LIVE_LLM_GUIDANCE=1 python -m llm.stored_guidance --live
    """
    assert [item.finding_id for item in out_of_date(published, planned)] == []
    assert [item.finding_id for item in out_of_date(published_samples, samples)] == []
    assert len(published.classifications) == 45 and len(published_samples.classifications) == 23


def test_every_published_guidance_names_who_wrote_it_and_from_what(
    published: ClassifiedFindings, published_samples: ClassifiedFindings
) -> None:
    known = {note.note_id for note in load_reference_notes()}
    # The ten P-256 texts of the corpus were last written on 30 December (issue #244). The
    # samples that show them took them from there, and no sample text of its own was written.
    assert published.guidance_written_on == "2026-12-30"
    assert published_samples.guidance_written_on == "2026-12-27"
    for stored in (published, published_samples):
        for entry in stored.classifications:
            assert entry.guidance_model == "gpt-4o", entry.finding_id
            assert entry.guidance_note_ids, entry.finding_id
            assert set(entry.guidance_note_ids) <= known, entry.finding_id
            assert 40 <= len(entry.migration_guidance) <= MAX_GUIDANCE_CHARS, entry.finding_id


def test_no_published_guidance_names_a_standard_or_scheme_its_notes_do_not(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    by_id = {note.note_id: note for note in load_reference_notes()}
    sinks = {item.finding_id: item for item in planned}
    for entry in published.classifications:
        notes = [by_id[note_id] for note_id in entry.guidance_note_ids]
        given = " ".join(note.text for note in notes)
        source = str(sinks[entry.finding_id].sink["context_window"])
        assert standards_named(entry.migration_guidance) <= standards_named(given + " " + source)
        assert schemes_named(entry.migration_guidance) <= schemes_named(given)
        finding = stored_finding(sinks[entry.finding_id], entry)
        assert check_guidance(entry.migration_guidance, finding, notes) == []


def test_published_guidance_opens_with_the_scanner_s_answer_where_it_settles_one(
    published: ClassifiedFindings,
) -> None:
    low = [
        entry
        for entry in published.classifications
        if entry.difficulty_by.value == "SCANNER"
        and entry.migration_difficulty is MigrationDifficulty.LOW
    ]
    high = [
        entry
        for entry in published.classifications
        if entry.difficulty_by.value == "SCANNER"
        and entry.migration_difficulty is MigrationDifficulty.HIGH
    ]
    medium = [
        entry
        for entry in published.classifications
        if entry.migration_difficulty is MigrationDifficulty.MEDIUM
    ]
    on_the_use = [
        entry
        for entry in published.classifications
        if entry.difficulty_reason
        == SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.MODEXP_PRECOMPILE]
    ]
    assert all(entry.difficulty_by.value == "SCANNER" for entry in published.classifications)
    assert (len(low), len(high), len(medium), len(on_the_use)) == (7, 17, 10, 3)
    for entry in low:
        assert entry.migration_guidance.startswith("This code does not have to change."), (
            entry.finding_id
        )
    # MEDIUM is settled only for a line whose check cannot be kept, so it reads as HIGH does.
    for entry in [*high, *medium]:
        assert "this code has to change" in entry.migration_guidance.lower(), entry.finding_id
    # Where the use decides, the text says on what condition and gives no flat answer.
    for entry in on_the_use:
        assert entry.migration_difficulty is MigrationDifficulty.UNKNOWN
        first = entry.migration_guidance.split(". ")[0]
        assert " if it is " in first and "plain arithmetic" in first, entry.finding_id
        assert "RSA" in entry.migration_guidance


def test_the_zero_hash_ecrecover_line_is_not_given_signer_advice(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    """Regression: this line multiplies a curve point, and was once told to use ERC-1271."""
    entry = next(
        entry
        for entry in published.classifications
        if entry.finding_id.endswith("VRF.sol:298:ecrecover")
    )
    assert entry.guidance_note_ids == ["note-ecrecover-point-multiplication"]
    assert "1271" not in entry.migration_guidance
    assert "SignatureChecker" not in entry.migration_guidance


def test_a_sample_finding_shared_with_the_corpus_shows_the_corpus_guidance(
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    published: ClassifiedFindings,
    published_samples: ClassifiedFindings,
) -> None:
    taken = corpus_answers(samples, planned, published)
    assert len(taken) == 16
    by_id = {entry.finding_id: entry for entry in published_samples.classifications}
    for finding_id, answer in taken.items():
        assert by_id[finding_id].migration_guidance == answer.migration_guidance
        assert by_id[finding_id].guidance_prompt_sha256 == answer.guidance_prompt_sha256


def test_the_module_imports_no_scanner_internals_or_model_client_library() -> None:
    text = (REPO_ROOT / "src" / "llm" / "stored_guidance.py").read_text(encoding="utf-8")
    for name in ("openai", "anthropic", "httpx", "requests"):
        assert f"import {name}" not in text and f"from {name}" not in text


# --- Added after seeded faults -------------------------------------------------------------


def test_the_stored_note_limit_is_twelve() -> None:
    assert MAX_GUIDANCE_NOTES == 12
    with pytest.raises(ValidationError):
        StoredClassification.model_validate(
            _stored(guidance_note_ids=[f"note-n{number}" for number in range(13)])
        )


def test_no_published_guidance_beside_a_settled_low_tells_the_developer_to_replace_the_check(
    published: ClassifiedFindings, published_samples: ClassifiedFindings
) -> None:
    from evals.guidance_quality import load_points

    group = next(
        group for group in load_points().groups if group.name == "CONTRACT_SIGNER_ACCEPTED"
    )
    assert len(group.must_not) == 2
    checked = 0
    for stored in (published, published_samples):
        for entry in stored.classifications:
            if (
                entry.difficulty_by.value == "SCANNER"
                and entry.migration_difficulty is MigrationDifficulty.LOW
            ):
                checked += 1
                for check in group.must_not:
                    assert not check.found_in(entry.migration_guidance), (
                        entry.finding_id,
                        check.says,
                    )
    assert checked == 7 + 4


def test_command_refuses_a_bad_budget_before_it_prints_an_estimate(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(_args(copies, "--budget-usd", "0")) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err


def test_command_sends_every_prompt_through_the_path_guard(
    copies: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from llm.corpus_classifier import PathGuardTransport

    def guard(sender: Any) -> PathGuardTransport:
        # Stands for a directory of this machine: the opening every guidance prompt has.
        return PathGuardTransport(sender, forbidden=(GUIDANCE_PROMPT_OPENING,))

    monkeypatch.setattr(stored_guidance, "PathGuardTransport", guard)
    transport = FakeTransport()
    assert main(_args(copies, "--live"), env={LIVE_FLAG: "1"}, transport=transport) == 2
    assert "a prompt names a directory of this machine" in capsys.readouterr().err
    assert transport.calls == []
