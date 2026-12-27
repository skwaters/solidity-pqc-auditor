"""Classifying the stored findings in full mode, with a fake model."""

from __future__ import annotations

import dataclasses
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from corpus.index import FindingsIndex, load_findings_index
from llm import corpus_classifier as classifier_module
from llm.classifier import Completion, ModelRouterConfig
from llm.corpus_classifier import (
    CEILING_CALLS_PER_FINDING,
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    DEFAULT_OUTPUT,
    LIVE_FLAG,
    MAX_FINDING_ID_CHARS,
    MAX_MODEL_NAME_CHARS,
    MAX_REASON_CHARS,
    MAX_TEXT_CHARS,
    ClassifiedFindings,
    CorpusClassificationError,
    DifficultySource,
    LocalPathError,
    PathGuardTransport,
    PlannedSink,
    RunOutcome,
    StoredClassification,
    StoredModelUsage,
    check_sink_paths,
    classify_planned,
    clean_model_text,
    context_digest,
    current_digests,
    estimate_run,
    is_plain_text,
    live_run_allowed,
    load_classified,
    local_directories,
    main,
    merge_run,
    pending_sinks,
    plan_sinks,
    prune,
    render_classified,
    repository_path,
    scanner_difficulty,
    settle,
    short_reason,
    sink_difficulty,
    stale_ids,
    to_stored,
    write_classified,
)
from llm.metered import (
    DEFAULT_BUDGET_USD,
    MAX_BUDGET_USD,
    PRICES,
    MeteredClient,
    ModelPrice,
    ModelUsage,
)
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    SETTLED_WITHOUT_SIGNER,
    SETTLED_WITHOUT_SIGNER_REASONS,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
    settled_reasons,
    signer_fields,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DIGEST = "a" * 64
ANSWER = json.dumps(
    {
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "rationale": "Recovers the signer and compares it.",
        "migration_guidance": "Move the check behind a verifier interface.",
    }
)
RLO = "‮"  # right-to-left override
ZWSP = "​"  # zero width space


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
def index() -> FindingsIndex:
    return load_findings_index(DEFAULT_INDEX)


@pytest.fixture(scope="module")
def planned(index: FindingsIndex) -> list[PlannedSink]:
    return plan_sinks(DEFAULT_MANIFEST, index)


@pytest.fixture
def at_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)


# --- Text --------------------------------------------------------------------------------


def test_context_digest_is_the_sha256_of_the_text() -> None:
    assert context_digest("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert context_digest("a\n") != context_digest("a")
    assert len(context_digest("é")) == 64


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("plain text", "plain text"),
        ("  padded  ", "padded"),
        ("two\nlines\r\nand\ttabs", "two lines and tabs"),
        ("many     spaces", "many spaces"),
        ("nul\x00byte and escape\x1b[31m", "nulbyte and escape[31m"),
        (f"hidden{ZWSP}space", "hiddenspace"),
        (f"reversed {RLO}txet", "reversed txet"),
        ("﻿marked", "marked"),
        ("no break", "no break"),
        ("line separator", "line separator"),
        ("café ≤ 2ⁿ", "café ≤ 2ⁿ"),
        ("<b>kept as text</b>", "<b>kept as text</b>"),
        ("", ""),
        (" \n\t ", ""),
    ],
)
def test_clean_model_text_gives_one_plain_line(raw: str, clean: str) -> None:
    assert clean_model_text(raw) == clean
    assert is_plain_text(clean)


@pytest.mark.parametrize(
    "text",
    [
        " leading",
        "trailing ",
        "two  spaces",
        "new\nline",
        "tab\there",
        "nul\x00",
        f"zero{ZWSP}width",
        f"over{RLO}ride",
        "no break",
        "line separator",
        "﻿mark",
    ],
)
def test_is_plain_text_refuses_hidden_and_spacing_characters(text: str) -> None:
    assert not is_plain_text(text)


def test_short_reason_is_one_short_line_with_key_like_text_masked() -> None:
    # Built here so that no key-shaped text sits in the source for a secrets scan to find.
    made_up = "sk-" + "a1B2" * 3
    error = ValueError(f"LLM HTTP 401: Incorrect credential {made_up}.\nTry again")
    reason = short_reason(error)
    assert reason == "ValueError: LLM HTTP 401: Incorrect credential sk-*** Try again"
    assert "a1B2" not in reason
    assert len(short_reason(ValueError("x" * 1000))) == MAX_REASON_CHARS


def test_short_reason_cut_at_a_space_is_still_one_plain_line() -> None:
    """Regression: a reason cut just after a space ended in it, and no record would hold it."""
    head = "ValueError: "
    words = "x" * (MAX_REASON_CHARS - len(head) - 1) + " and more words after the limit"
    reason = short_reason(ValueError(words))
    assert reason == head + "x" * (MAX_REASON_CHARS - len(head) - 1)
    assert len(reason) == MAX_REASON_CHARS - 1 and is_plain_text(reason)


# --- Stored models -----------------------------------------------------------------------


def _stored(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "finding_id": "demo:rev:Demo.sol:5:ecrecover",
        "context_sha256": DIGEST,
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "difficulty_by": "MODEL",
        "rationale": "Recovers the signer.",
        "migration_guidance": "Use a verifier interface.",
        "model": "gpt-4o-mini",
    }
    payload.update(overrides)
    return payload


def test_stored_classification_round_trips_through_json() -> None:
    stored = StoredClassification.model_validate(_stored())
    assert StoredClassification.model_validate_json(stored.model_dump_json()) == stored


def test_stored_classification_text_may_be_omitted() -> None:
    payload = _stored()
    del payload["rationale"]
    del payload["migration_guidance"]
    stored = StoredClassification.model_validate(payload)
    assert (stored.rationale, stored.migration_guidance) == ("", "")


@pytest.mark.parametrize(
    "field",
    [
        "finding_id",
        "context_sha256",
        "usage_category",
        "migration_difficulty",
        "difficulty_by",
        "model",
    ],
)
def test_stored_classification_requires_its_fields(field: str) -> None:
    payload = _stored()
    del payload[field]
    with pytest.raises(ValidationError):
        StoredClassification.model_validate(payload)


def test_stored_classification_accepts_values_at_the_limits() -> None:
    stored = StoredClassification.model_validate(
        _stored(
            finding_id="f" * MAX_FINDING_ID_CHARS,
            rationale="r" * MAX_TEXT_CHARS,
            migration_guidance="g" * MAX_TEXT_CHARS,
            model="m" * MAX_MODEL_NAME_CHARS,
        )
    )
    assert len(stored.rationale) == MAX_TEXT_CHARS


@pytest.mark.parametrize(
    "overrides",
    [
        {"finding_id": ""},
        {"finding_id": "f" * (MAX_FINDING_ID_CHARS + 1)},
        {"finding_id": None},
        {"context_sha256": ""},
        {"context_sha256": "a" * 63},
        {"context_sha256": "a" * 65},
        {"context_sha256": "A" * 64},
        {"context_sha256": "g" * 64},
        {"context_sha256": DIGEST + "\n"},
        {"usage_category": "SIGNING"},
        {"usage_category": ""},
        {"usage_category": None},
        {"migration_difficulty": "EASY"},
        {"migration_difficulty": None},
        {"rationale": "r" * (MAX_TEXT_CHARS + 1)},
        {"rationale": "two\nlines"},
        {"rationale": f"hidden{ZWSP}"},
        {"rationale": f"{RLO}reversed"},
        {"rationale": " padded"},
        {"rationale": None},
        {"migration_guidance": "g" * (MAX_TEXT_CHARS + 1)},
        {"migration_guidance": "nul\x00"},
        {"migration_guidance": "two  spaces"},
        {"migration_guidance": 5},
        {"model": ""},
        {"model": "m" * (MAX_MODEL_NAME_CHARS + 1)},
        {"model": "gpt 4o"},
        {"model": "<b>gpt</b>"},
        {"model": "-gpt"},
        {"model": "gpt-4o\n"},
        {"confidence": 0.9},
        {"difficulty_by": "HUMAN"},
        {"difficulty_by": "scanner"},
        {"difficulty_by": ""},
        {"difficulty_by": None},
        # A model's difficulty carries no scanner reason.
        {"difficulty_reason": SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY]},
        {"difficulty_reason": "Because."},
        {"difficulty_reason": None},
        {"difficulty_reason": 5},
        # A settled difficulty carries the scanner's own sentence for that value.
        {"difficulty_by": "SCANNER"},
        {"difficulty_by": "SCANNER", "difficulty_reason": ""},
        {"difficulty_by": "SCANNER", "difficulty_reason": "Because."},
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "MEDIUM",
            "difficulty_reason": SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "LOW",
            "difficulty_reason": SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "HIGH",
            "difficulty_reason": SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_OR_CONTRACT],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "HIGH",
            "difficulty_reason": SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY] + " ",
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "HIGH",
            "difficulty_reason": "<b>" + SETTLED_DIFFICULTY_REASONS[SignerSupport.KEY_ONLY],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "UNKNOWN",
            "difficulty_reason": "x" * (MAX_TEXT_CHARS + 1),
        },
        # A reason for a kind of line belongs to that kind's value, and to the scanner.
        {"difficulty_reason": SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.P256]},
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "HIGH",
            "difficulty_reason": SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.P256],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "MEDIUM",
            "difficulty_reason": SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.BN254_PRECOMPILE],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "LOW",
            "difficulty_reason": SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.MODEXP_PRECOMPILE],
        },
        {
            "difficulty_by": "SCANNER",
            "migration_difficulty": "UNKNOWN",
            "difficulty_reason": SETTLED_WITHOUT_SIGNER_REASONS[PrimitiveType.RSA][:-1],
        },
    ],
)
def test_stored_classification_refuses_bad_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        StoredClassification.model_validate(_stored(**overrides))


def _settled(support: SignerSupport, **overrides: object) -> dict[str, object]:
    return _stored(
        migration_difficulty=SETTLED_DIFFICULTY[support].value,
        difficulty_by="SCANNER",
        difficulty_reason=SETTLED_DIFFICULTY_REASONS[support],
        **overrides,
    )


@pytest.mark.parametrize("support", list(SETTLED_DIFFICULTY))
def test_a_settled_classification_round_trips_with_its_reason(support: SignerSupport) -> None:
    stored = StoredClassification.model_validate(_settled(support))
    assert stored.difficulty_by is DifficultySource.SCANNER
    assert stored.migration_difficulty is SETTLED_DIFFICULTY[support]
    assert stored.difficulty_reason == SETTLED_DIFFICULTY_REASONS[support]
    assert StoredClassification.model_validate_json(stored.model_dump_json()) == stored


@pytest.mark.parametrize("kind", list(SETTLED_WITHOUT_SIGNER))
def test_a_classification_settled_by_the_kind_of_line_round_trips_with_its_reason(
    kind: PrimitiveType,
) -> None:
    stored = StoredClassification.model_validate(
        _stored(
            migration_difficulty=SETTLED_WITHOUT_SIGNER[kind].value,
            difficulty_by="SCANNER",
            difficulty_reason=SETTLED_WITHOUT_SIGNER_REASONS[kind],
        )
    )
    assert stored.difficulty_by is DifficultySource.SCANNER
    assert stored.migration_difficulty is SETTLED_WITHOUT_SIGNER[kind]
    assert stored.difficulty_reason == SETTLED_WITHOUT_SIGNER_REASONS[kind]
    assert StoredClassification.model_validate_json(stored.model_dump_json()) == stored


@pytest.mark.parametrize("difficulty", list(MigrationDifficulty))
def test_a_model_s_difficulty_may_be_any_value_and_has_no_reason(
    difficulty: MigrationDifficulty,
) -> None:
    payload = _stored(migration_difficulty=difficulty.value)
    stored = StoredClassification.model_validate(payload)
    assert stored.difficulty_by is DifficultySource.MODEL
    assert stored.difficulty_reason == ""
    assert StoredClassification.model_validate({**payload, "difficulty_reason": ""}) == stored


def test_a_reason_over_the_text_limit_is_refused_for_its_length() -> None:
    payload = _stored(
        difficulty_by="SCANNER",
        migration_difficulty="UNKNOWN",
        difficulty_reason="x" * (MAX_TEXT_CHARS + 1),
    )
    with pytest.raises(ValidationError) as caught:
        StoredClassification.model_validate(payload)
    assert [error["type"] for error in caught.value.errors()] == ["string_too_long"]
    assert caught.value.errors()[0]["loc"] == ("difficulty_reason",)


def test_difficulty_source_has_two_values() -> None:
    assert [source.value for source in DifficultySource] == ["SCANNER", "MODEL"]


@pytest.mark.parametrize("support", list(SignerSupport))
def test_scanner_difficulty_gives_the_value_with_its_reason(support: SignerSupport) -> None:
    found = scanner_difficulty(support)
    if support in SETTLED_DIFFICULTY:
        assert found == (SETTLED_DIFFICULTY[support], SETTLED_DIFFICULTY_REASONS[support])
    else:
        assert found is None


@pytest.mark.parametrize("kind", list(PrimitiveType))
@pytest.mark.parametrize("support", list(SignerSupport))
def test_scanner_difficulty_uses_the_kind_only_where_no_signer_is_checked(
    support: SignerSupport, kind: PrimitiveType
) -> None:
    found = scanner_difficulty(support, kind)
    if support is SignerSupport.NOT_APPLICABLE and kind in SETTLED_WITHOUT_SIGNER:
        assert found == (SETTLED_WITHOUT_SIGNER[kind], SETTLED_WITHOUT_SIGNER_REASONS[kind])
    else:
        assert found == scanner_difficulty(support)
    assert scanner_difficulty(support, None) == scanner_difficulty(support)


@pytest.mark.parametrize(
    ("pattern", "support", "expected"),
    [
        ("0x05", "NOT_APPLICABLE", MigrationDifficulty.UNKNOWN),
        ("0x08", "NOT_APPLICABLE", MigrationDifficulty.HIGH),
        ("P256.verify", "NOT_APPLICABLE", MigrationDifficulty.MEDIUM),
        ("RSA.", "NOT_APPLICABLE", MigrationDifficulty.MEDIUM),
        ("ecrecover", "NOT_APPLICABLE", MigrationDifficulty.HIGH),
        ("ecrecover", "KEY_OR_CONTRACT", MigrationDifficulty.LOW),
        ("ecrecover", "CALLERS_UNKNOWN", MigrationDifficulty.UNKNOWN),
        ("ECDSA.", "NOT_APPLICABLE", None),
        ("0x08", "NOT_REACHED", None),
        ("P256.", "NOT_ASSESSED", None),
    ],
)
def test_sink_difficulty_reads_the_signer_answer_and_the_kind_of_a_scanner_finding(
    pattern: str, support: str, expected: MigrationDifficulty | None
) -> None:
    sink: Any = {
        "file_path": "A.sol",
        "line_number": 1,
        "matched_pattern": pattern,
        "sink_line": "x",
        "context_window": "x",
        "signer_support": support,
    }
    found = sink_difficulty(sink)
    if expected is None:
        assert found is None
    else:
        assert found is not None and found[0] is expected
        assert settled_reasons()[found[1]] is expected
    # A finding from a scanner that gave no signer answer is left to the model.
    del sink["signer_support"]
    assert sink_difficulty(sink) is None


def test_every_settled_reason_fits_the_stored_text_limit() -> None:
    assert len(settled_reasons()) == 12
    for reason in settled_reasons():
        assert len(reason) <= MAX_TEXT_CHARS
        assert is_plain_text(reason)
        assert clean_model_text(reason) == reason


def _usage(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "model": "gpt-4o-mini",
        "calls": 3,
        "prompt_tokens": 1500,
        "completion_tokens": 180,
        "cost_usd": 0.25,
    }
    payload.update(overrides)
    return payload


def test_stored_usage_round_trips_and_may_be_zero() -> None:
    record = StoredModelUsage.model_validate(_usage())
    assert StoredModelUsage.model_validate_json(record.model_dump_json()) == record
    zero = _usage(calls=0, prompt_tokens=0, completion_tokens=0, cost_usd=0)
    assert StoredModelUsage.model_validate(zero).cost_usd == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"model": ""},
        {"model": "two words"},
        {"calls": -1},
        {"calls": 1.5},
        {"calls": None},
        {"prompt_tokens": -1},
        {"completion_tokens": -1},
        {"cost_usd": -0.01},
        {"cost_usd": None},
        {"currency": "USD"},
    ],
)
def test_stored_usage_refuses_bad_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        StoredModelUsage.model_validate(_usage(**overrides))


def _file(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "generated_on": "2026-12-11",
        "usage": [_usage()],
        "cost_usd": 0.25,
        "classifications": [_stored()],
    }
    payload.update(overrides)
    return payload


def test_classified_findings_round_trip_through_json() -> None:
    stored = ClassifiedFindings.model_validate(_file())
    assert ClassifiedFindings.model_validate_json(render_classified(stored)) == stored
    assert render_classified(stored).endswith("}\n")


def test_classified_findings_may_hold_nothing_but_a_date() -> None:
    stored = ClassifiedFindings.model_validate({"generated_on": "2026-12-11"})
    assert (stored.usage, stored.cost_usd, stored.classifications) == ([], 0.0, [])


@pytest.mark.parametrize(
    "overrides",
    [
        {"generated_on": ""},
        {"generated_on": "2026-13-01"},
        {"generated_on": "2026-02-30"},
        {"generated_on": "11/12/2026"},
        {"generated_on": "20261211"},
        {"generated_on": "2026-12-11T10:00:00"},
        {"generated_on": "2026-12-11\n"},
        {"generated_on": None},
        {"cost_usd": 0.26},
        {"cost_usd": 0.0},
        {"cost_usd": -0.25},
        {"cost_usd": MAX_BUDGET_USD + 0.01, "usage": [_usage(cost_usd=MAX_BUDGET_USD + 0.01)]},
        {"usage": [_usage(), _usage()], "cost_usd": 0.5},
        {"classifications": [_stored(), _stored()]},
        {"classifications": "none"},
        {"notes": "x"},
    ],
)
def test_classified_findings_refuse_bad_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ClassifiedFindings.model_validate(_file(**overrides))


def test_classified_findings_require_a_date() -> None:
    payload = _file()
    del payload["generated_on"]
    with pytest.raises(ValidationError):
        ClassifiedFindings.model_validate(payload)


def test_classified_findings_may_cost_exactly_the_most_a_run_may_spend() -> None:
    stored = ClassifiedFindings.model_validate(
        _file(cost_usd=MAX_BUDGET_USD, usage=[_usage(cost_usd=MAX_BUDGET_USD)])
    )
    assert stored.cost_usd == MAX_BUDGET_USD


def test_load_classified_reports_a_missing_or_invalid_file(tmp_path: Path) -> None:
    with pytest.raises(CorpusClassificationError, match="do not exist"):
        load_classified(tmp_path / "none.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(CorpusClassificationError, match="invalid stored classifications"):
        load_classified(bad)
    bad.write_text(json.dumps(_file(classifications=[_stored(rationale="a\nb")])), "utf-8")
    with pytest.raises(CorpusClassificationError, match="invalid stored classifications"):
        load_classified(bad)


def test_write_then_load_gives_the_same_file(tmp_path: Path) -> None:
    stored = ClassifiedFindings.model_validate(_file())
    path = tmp_path / "nested" / "classified.json"
    write_classified(stored, path)
    assert load_classified(path) == stored


# --- What is sent ------------------------------------------------------------------------


def test_repository_path_is_relative_with_forward_slashes(tmp_path: Path) -> None:
    inside = tmp_path / "corpus" / "sources" / "A.sol"
    assert repository_path(inside, tmp_path) == "corpus/sources/A.sol"
    assert repository_path(tmp_path / "x" / ".." / "B.sol", tmp_path) == "B.sol"


def test_repository_path_refuses_a_file_outside_the_repository(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(LocalPathError) as caught:
        repository_path(tmp_path / "elsewhere" / "Secret.sol", root)
    assert str(caught.value) == "Secret.sol is outside the repository"
    assert str(tmp_path) not in str(caught.value)


def test_plan_pairs_every_stored_finding_with_a_relative_path(
    planned: list[PlannedSink], index: FindingsIndex
) -> None:
    stored = [finding.finding_id for entry in index.entries for finding in entry.findings]
    assert [item.finding_id for item in planned] == stored
    assert len(planned) == 45
    home = str(Path.home())
    for item in planned:
        path = str(item.sink["file_path"])
        assert path.startswith(("corpus/sources/", "evals/golden_dataset/")), path
        assert not Path(path).is_absolute()
        assert home not in path and str(REPO_ROOT) not in path
        assert (REPO_ROOT / path).is_file()
    check_sink_paths(planned)


def test_plan_keeps_the_text_the_index_quotes(
    planned: list[PlannedSink], index: FindingsIndex
) -> None:
    digests = current_digests(index)
    assert len(digests) == 45
    for item in planned:
        assert context_digest(str(item.sink["context_window"])) == digests[item.finding_id]


def test_plan_routes_each_finding_to_a_priced_model(planned: list[PlannedSink]) -> None:
    counts: dict[str, int] = {}
    for item in planned:
        counts[item.model] = counts.get(item.model, 0) + 1
    assert counts == {"gpt-4o-mini": 26, "gpt-4o": 19}
    assert set(counts) <= set(PRICES)


def test_plan_uses_the_router_it_is_given(index: FindingsIndex) -> None:
    router = ModelRouterConfig(fast_model="fast", reasoning_model="slow")
    models = {item.model for item in plan_sinks(DEFAULT_MANIFEST, index, router=router)}
    assert models == {"fast", "slow"}


def test_plan_refuses_an_index_that_a_fresh_scan_does_not_give(index: FindingsIndex) -> None:
    payload = index.model_dump()
    payload["entries"][0]["findings"][0]["context_window"] += "\n// edited"
    with pytest.raises(CorpusClassificationError, match="python -m corpus.publish"):
        plan_sinks(DEFAULT_MANIFEST, FindingsIndex.model_validate(payload))
    fewer = index.model_dump()
    fewer["entries"][0]["findings"] = []
    fewer["packages"] = None
    with pytest.raises(CorpusClassificationError, match="does not match a fresh scan"):
        plan_sinks(DEFAULT_MANIFEST, FindingsIndex.model_validate(fewer))


def test_plan_refuses_a_repository_root_that_does_not_hold_the_corpus(
    index: FindingsIndex, tmp_path: Path
) -> None:
    with pytest.raises(LocalPathError, match="is outside the repository"):
        plan_sinks(DEFAULT_MANIFEST, index, root=tmp_path)


def _with_path(item: PlannedSink, path: str) -> PlannedSink:
    return PlannedSink(item.finding_id, {**item.sink, "file_path": path}, item.model)


@pytest.mark.parametrize(
    "path",
    ["/Users/someone/project/A.sol", "../outside/A.sol", "corpus/../../A.sol", "corpus\\A.sol"],
)
def test_sink_with_a_path_that_is_not_repository_relative_is_refused(
    planned: list[PlannedSink], path: str, at_root: None
) -> None:
    bad = [_with_path(planned[0], path)]
    with pytest.raises(LocalPathError, match="does not have a repository-relative path"):
        check_sink_paths(bad)
    transport = FakeTransport()
    with pytest.raises(LocalPathError):
        classify_planned(bad, transport)
    assert transport.calls == []


def test_path_guard_stops_a_prompt_that_names_a_local_directory() -> None:
    inner = FakeTransport()
    guard = PathGuardTransport(inner)
    for directory in local_directories():
        with pytest.raises(LocalPathError, match="names a directory of this machine"):
            guard.complete_with_usage(f"file_path: {directory}/A.sol", model="m")
    assert inner.calls == []
    assert guard.complete_with_usage("file_path: corpus/A.sol", model="m").text == ANSWER
    assert inner.calls == [("m", "file_path: corpus/A.sol")]


def test_path_guard_watches_the_home_and_repository_directories() -> None:
    directories = local_directories()
    assert str(Path.home()) in directories
    assert str(REPO_ROOT) in directories
    assert all(directory for directory in directories)
    assert PathGuardTransport(FakeTransport()).forbidden == directories


def test_path_guard_passes_the_output_cap_on() -> None:
    seen: list[int | None] = []

    class _Inner:
        def complete_with_usage(
            self, prompt: str, *, model: str, max_output_tokens: int | None = None
        ) -> Completion:
            seen.append(max_output_tokens)
            return Completion(text="{}")

    PathGuardTransport(_Inner(), forbidden=("/nowhere",)).complete_with_usage(
        "p", model="m", max_output_tokens=77
    )
    assert seen == [77]


# --- Estimate ----------------------------------------------------------------------------


def test_ceiling_counts_every_retry_full_mode_allows() -> None:
    assert CEILING_CALLS_PER_FINDING == 25


def test_estimate_for_the_stored_findings_is_inside_the_budget(planned: list[PlannedSink]) -> None:
    estimate = estimate_run(planned)
    assert estimate.finding_count == 45
    assert estimate.findings_by_model == {"gpt-4o-mini": 26, "gpt-4o": 19}
    assert estimate.ceiling_calls == 45 * 25
    assert 0.05 < estimate.one_call_usd < 0.15
    # Three tool requests and an investigation for every finding still fit.
    assert 8 * estimate.one_call_usd < DEFAULT_BUDGET_USD
    # The ceiling does not, which is why the run is held to a budget.
    assert DEFAULT_BUDGET_USD < estimate.ceiling_usd < MAX_BUDGET_USD


def test_estimate_of_nothing_is_zero() -> None:
    estimate = estimate_run([])
    assert (estimate.finding_count, estimate.ceiling_calls) == (0, 0)
    assert (estimate.one_call_usd, estimate.ceiling_usd) == (0.0, 0.0)
    assert estimate.findings_by_model == {}


def test_estimate_uses_the_prices_it_is_given(planned: list[PlannedSink]) -> None:
    free = {name: ModelPrice(0.0, 0.0) for name in PRICES}
    assert estimate_run(planned[:3], prices=free).ceiling_usd == 0
    double = {
        name: ModelPrice(2 * price.input_per_million, 2 * price.output_per_million)
        for name, price in PRICES.items()
    }
    assert estimate_run(planned[:3], prices=double).one_call_usd == pytest.approx(
        2 * estimate_run(planned[:3]).one_call_usd
    )


def test_estimate_refuses_a_model_with_no_recorded_price(planned: list[PlannedSink]) -> None:
    unpriced = [PlannedSink(planned[0].finding_id, planned[0].sink, "unknown-model")]
    with pytest.raises(CorpusClassificationError, match="no price is recorded"):
        estimate_run(unpriced)


# --- Run ---------------------------------------------------------------------------------


def test_run_classifies_each_finding_and_sends_only_relative_paths(
    planned: list[PlannedSink], at_root: None
) -> None:
    transport = FakeTransport()
    outcome = classify_planned(planned[:4], MeteredClient(transport, budget_usd=1.0))
    assert [entry.finding_id for entry in outcome.classified] == [
        item.finding_id for item in planned[:4]
    ]
    assert (outcome.failures, outcome.not_attempted, outcome.stopped_for_budget) == ([], [], False)
    first = outcome.classified[0]
    assert first.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    # The model says MEDIUM. The first finding is a library line no function in its file
    # reaches, so the scanner settles its difficulty and the model's value is not kept.
    assert planned[0].sink["signer_support"] == "CALLERS_UNKNOWN"
    assert first.migration_difficulty is MigrationDifficulty.UNKNOWN
    assert first.difficulty_by is DifficultySource.SCANNER
    assert first.difficulty_reason == SETTLED_DIFFICULTY_REASONS[SignerSupport.CALLERS_UNKNOWN]
    assert first.rationale == "Recovers the signer and compares it."
    assert first.model == planned[0].model
    assert first.context_sha256 == context_digest(str(planned[0].sink["context_window"]))
    assert len(transport.calls) == 4
    for (model, prompt), item in zip(transport.calls, planned[:4], strict=True):
        assert model == item.model
        assert f"file_path: {item.sink['file_path']}\n" in prompt
        assert str(Path.home()) not in prompt
        assert str(REPO_ROOT) not in prompt


def test_run_stores_model_text_as_one_plain_line(planned: list[PlannedSink], at_root: None) -> None:
    answer = json.dumps(
        {
            "usage_category": "TOKEN_PERMIT",
            "migration_difficulty": "HIGH",
            "rationale": f"first line\nsecond {RLO}line{ZWSP}  <script>alert(1)</script>",
            "migration_guidance": "\tindented\x00 ",
        }
    )
    outcome = classify_planned(planned[:1], FakeTransport(answer))
    stored = outcome.classified[0]
    assert stored.rationale == "first line second line <script>alert(1)</script>"
    assert stored.migration_guidance == "indented"


def test_run_records_a_finding_the_model_cannot_classify_and_goes_on(
    planned: list[PlannedSink], at_root: None
) -> None:
    transport = FakeTransport("this is not JSON")
    outcome = classify_planned(planned[:2], transport)
    assert outcome.classified == []
    assert [finding_id for finding_id, _reason in outcome.failures] == [
        item.finding_id for item in planned[:2]
    ]
    assert all(reason.startswith("ClassificationError: ") for _id, reason in outcome.failures)
    assert not outcome.stopped_for_budget
    assert len(transport.calls) > 2


def test_run_does_not_store_text_that_is_too_long(
    planned: list[PlannedSink], at_root: None
) -> None:
    answer = json.dumps(
        {
            "usage_category": "OTHER",
            "migration_difficulty": "LOW",
            "rationale": "r" * (MAX_TEXT_CHARS + 1),
            "migration_guidance": "",
        }
    )
    outcome = classify_planned(planned[:1], FakeTransport(answer))
    assert outcome.classified == []
    assert outcome.failures[0][0] == planned[0].finding_id
    assert outcome.failures[0][1].startswith("ValidationError: ")


def test_run_stops_at_the_budget_and_keeps_what_it_has(
    planned: list[PlannedSink], at_root: None
) -> None:
    # One hundredth of a cent per input token, so 0.50 US dollars buys 5,000 tokens.
    # The first prompt is under 5,000 bytes and is sent. It is reported as 4,000
    # tokens, which leaves too little for the next prompt.
    prices = {name: ModelPrice(100.0, 0.0) for name in PRICES}
    transport = FakeTransport(prompt_tokens=4000)
    client = MeteredClient(transport, budget_usd=0.5, prices=prices)
    outcome = classify_planned(planned[:5], client)
    assert outcome.stopped_for_budget
    assert [entry.finding_id for entry in outcome.classified] == [planned[0].finding_id]
    assert outcome.not_attempted == [item.finding_id for item in planned[1:5]]
    assert outcome.failures == []
    assert len(transport.calls) == 1
    assert client.spent_usd == pytest.approx(0.4)


def test_run_with_room_in_the_budget_is_not_stopped(
    planned: list[PlannedSink], at_root: None
) -> None:
    prices = {name: ModelPrice(100.0, 0.0) for name in PRICES}
    client = MeteredClient(FakeTransport(prompt_tokens=0), budget_usd=0.5, prices=prices)
    outcome = classify_planned(planned[:5], client)
    assert not outcome.stopped_for_budget
    assert len(outcome.classified) == 5
    assert outcome.not_attempted == []


def test_run_calls_the_checkpoint_after_every_finding(
    planned: list[PlannedSink], at_root: None
) -> None:
    seen: list[tuple[int, int]] = []

    class _FailsSecond(FakeTransport):
        def complete_with_usage(
            self, prompt: str, *, model: str, max_output_tokens: int | None = None
        ) -> Completion:
            completion = super().complete_with_usage(
                prompt, model=model, max_output_tokens=max_output_tokens
            )
            second = f"file_path: {planned[1].sink['file_path']}\n"
            wanted = f"line_number: {planned[1].sink['line_number']}\n"
            if second in prompt and wanted in prompt:
                return Completion(text="not JSON", prompt_tokens=1, completion_tokens=1)
            return completion

    outcome = classify_planned(
        planned[:3],
        _FailsSecond(),
        checkpoint=lambda so_far: seen.append((len(so_far.classified), len(so_far.failures))),
    )
    assert seen == [(1, 0), (1, 1), (2, 1)]
    assert [finding_id for finding_id, _reason in outcome.failures] == [planned[1].finding_id]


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

    output = tmp_path / "classified.json"
    with pytest.raises(KeyboardInterrupt):
        main(
            ["--output", str(output), "--live"],
            env={LIVE_FLAG: "1"},
            transport=_Dies(),
            today="2026-12-11",
        )
    stored = load_classified(output)
    assert len(stored.classifications) == 3
    assert sum(record.calls for record in stored.usage) == 3
    # The next run carries on from there.
    resumed = FakeTransport()
    assert (
        main(
            ["--output", str(output), "--live"],
            env={LIVE_FLAG: "1"},
            transport=resumed,
            today="2026-12-12",
        )
        == 0
    )
    assert len(resumed.calls) == 42
    final = load_classified(output)
    assert len(final.classifications) == 45
    assert sum(record.calls for record in final.usage) == 45
    assert final.generated_on == "2026-12-12"


def test_run_must_start_in_the_repository_root(
    planned: list[PlannedSink], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    transport = FakeTransport()
    with pytest.raises(CorpusClassificationError, match="run from the repository root"):
        classify_planned(planned[:1], transport)
    assert transport.calls == []


def test_to_stored_takes_the_model_from_the_plan(planned: list[PlannedSink]) -> None:
    item = planned[0]
    finding = CryptographicFinding(
        file_path=str(item.sink["file_path"]),
        line_number=int(item.sink["line_number"]),
        primitive_type="ECRECOVER",
        usage_category="MULTISIG_THRESHOLD",
        migration_difficulty="LOW",
        matched_pattern=str(item.sink["matched_pattern"]),
        sink_line=str(item.sink["sink_line"]),
        context_window=str(item.sink["context_window"]),
        rationale=" why ",
    )
    stored = to_stored(item, finding)
    assert (stored.finding_id, stored.model) == (item.finding_id, item.model)
    assert (stored.rationale, stored.migration_guidance) == ("why", "")
    assert stored.usage_category is UsageCategory.MULTISIG_THRESHOLD
    # The finding carries no signer answer, so the difficulty is the model's.
    assert stored.difficulty_by is DifficultySource.MODEL
    assert (stored.migration_difficulty, stored.difficulty_reason) == (MigrationDifficulty.LOW, "")


def _finding_of(
    item: PlannedSink, support: SignerSupport, difficulty: str, primitive: str = "ECDSA"
) -> CryptographicFinding:
    return CryptographicFinding(
        file_path=str(item.sink["file_path"]),
        line_number=int(item.sink["line_number"]),
        primitive_type=primitive,
        usage_category="AUTH_SIGNER_CHECK",
        migration_difficulty=difficulty,
        matched_pattern=str(item.sink["matched_pattern"]),
        sink_line=str(item.sink["sink_line"]),
        context_window=str(item.sink["context_window"]),
        signer_support=support,
    )


@pytest.mark.parametrize("support", list(SignerSupport))
def test_to_stored_says_who_decided_the_difficulty(
    planned: list[PlannedSink], support: SignerSupport
) -> None:
    settled = SETTLED_DIFFICULTY.get(support)
    # The finding says MEDIUM, which no signer answer settles: a settled value is the rule's.
    # Its kind is one the rule by kind leaves out.
    stored = to_stored(planned[0], _finding_of(planned[0], support, "MEDIUM"))
    if settled is None:
        assert stored.difficulty_by is DifficultySource.MODEL
        assert stored.difficulty_reason == ""
        assert stored.migration_difficulty is MigrationDifficulty.MEDIUM
    else:
        assert stored.difficulty_by is DifficultySource.SCANNER
        assert stored.difficulty_reason == SETTLED_DIFFICULTY_REASONS[support]
        assert stored.migration_difficulty is settled


@pytest.mark.parametrize("kind", list(SETTLED_WITHOUT_SIGNER))
def test_to_stored_gives_a_line_that_checks_no_signer_the_difficulty_of_its_kind(
    planned: list[PlannedSink], kind: PrimitiveType
) -> None:
    # The finding says LOW, which the rule by kind never gives.
    finding = _finding_of(planned[0], SignerSupport.NOT_APPLICABLE, "LOW", kind.value)
    stored = to_stored(planned[0], finding)
    assert stored.difficulty_by is DifficultySource.SCANNER
    assert stored.migration_difficulty is SETTLED_WITHOUT_SIGNER[kind]
    assert stored.difficulty_reason == SETTLED_WITHOUT_SIGNER_REASONS[kind]
    # The same line with a signer answer that is not read is the model's.
    unread = to_stored(
        planned[0], _finding_of(planned[0], SignerSupport.NOT_REACHED, "LOW", kind.value)
    )
    assert unread.difficulty_by is DifficultySource.MODEL
    assert (unread.migration_difficulty, unread.difficulty_reason) == (MigrationDifficulty.LOW, "")


# --- Stored file and the index -------------------------------------------------------------


def _classified_for(index: FindingsIndex, count: int) -> ClassifiedFindings:
    digests = list(current_digests(index).items())[:count]
    return ClassifiedFindings(
        generated_on="2026-12-01",
        usage=[StoredModelUsage.model_validate(_usage(cost_usd=0.1))],
        cost_usd=0.1,
        classifications=[
            StoredClassification.model_validate(_stored(finding_id=key, context_sha256=digest))
            for key, digest in digests
        ],
    )


def test_stale_ids_names_a_finding_that_is_gone_or_quotes_other_text(index: FindingsIndex) -> None:
    stored = _classified_for(index, 3)
    assert stale_ids(stored, index) == []
    changed = stored.model_dump()
    changed["classifications"][1]["context_sha256"] = DIGEST
    changed["classifications"][2]["finding_id"] = "gone:rev:Gone.sol:1:ecrecover"
    stale = ClassifiedFindings.model_validate(changed)
    assert stale_ids(stale, index) == [
        stored.classifications[1].finding_id,
        "gone:rev:Gone.sol:1:ecrecover",
    ]
    pruned = prune(stale, index)
    assert pruned.classifications == [stored.classifications[0]]
    assert (pruned.generated_on, pruned.usage, pruned.cost_usd) == (
        stored.generated_on,
        stored.usage,
        stored.cost_usd,
    )
    assert prune(stored, index) == stored


def test_pending_sinks_are_the_ones_with_no_current_classification(
    planned: list[PlannedSink], index: FindingsIndex
) -> None:
    assert pending_sinks(planned, None, index) == planned
    stored = _classified_for(index, 3)
    assert pending_sinks(planned, stored, index) == planned[3:]
    changed = stored.model_dump()
    changed["classifications"][0]["context_sha256"] = DIGEST
    stale = ClassifiedFindings.model_validate(changed)
    assert pending_sinks(planned, stale, index) == [planned[0], *planned[3:]]


def _outcome(index: FindingsIndex, positions: list[int], **overrides: object) -> RunOutcome:
    digests = list(current_digests(index).items())
    return RunOutcome(
        classified=[
            StoredClassification.model_validate(
                _stored(
                    finding_id=digests[position][0],
                    context_sha256=digests[position][1],
                    **overrides,
                )
            )
            for position in positions
        ]
    )


def test_merge_keeps_index_order_replaces_old_answers_and_adds_usage(index: FindingsIndex) -> None:
    previous = _classified_for(index, 3)
    outcome = _outcome(index, [4, 1], rationale="newer")
    spent = {
        "gpt-4o-mini": ModelUsage(calls=2, prompt_tokens=10, completion_tokens=5, cost_usd=0.02),
        "gpt-4o": ModelUsage(calls=1, prompt_tokens=7, completion_tokens=3, cost_usd=0.0300004),
    }
    merged = merge_run(previous, outcome, spent, index=index, today="2026-12-11")
    ids = list(current_digests(index))
    assert [entry.finding_id for entry in merged.classifications] == [
        ids[0],
        ids[1],
        ids[2],
        ids[4],
    ]
    assert [entry.rationale for entry in merged.classifications] == [
        "Recovers the signer.",
        "newer",
        "Recovers the signer.",
        "newer",
    ]
    assert merged.generated_on == "2026-12-11"
    assert [(record.model, record.calls) for record in merged.usage] == [
        ("gpt-4o", 1),
        ("gpt-4o-mini", 5),
    ]
    mini = merged.usage[1]
    assert (mini.prompt_tokens, mini.completion_tokens) == (1510, 185)
    assert mini.cost_usd == pytest.approx(0.12)
    assert merged.usage[0].cost_usd == 0.03
    assert merged.cost_usd == pytest.approx(0.15)
    assert ClassifiedFindings.model_validate_json(render_classified(merged)) == merged


def test_merge_with_no_earlier_file_holds_the_run_alone(index: FindingsIndex) -> None:
    outcome = _outcome(index, [2, 0])
    merged = merge_run(None, outcome, {}, index=index, today="2026-12-11")
    ids = list(current_digests(index))
    assert [entry.finding_id for entry in merged.classifications] == [ids[0], ids[2]]
    assert (merged.usage, merged.cost_usd) == ([], 0.0)


def test_merge_drops_an_earlier_answer_that_is_out_of_date(index: FindingsIndex) -> None:
    previous = _classified_for(index, 2).model_dump()
    previous["classifications"][0]["context_sha256"] = DIGEST
    merged = merge_run(
        ClassifiedFindings.model_validate(previous),
        RunOutcome(),
        {},
        index=index,
        today="2026-12-11",
    )
    assert [entry.finding_id for entry in merged.classifications] == [
        list(current_digests(index))[1]
    ]
    assert merged.cost_usd == pytest.approx(0.1)


# --- Command -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("live", "value", "allowed"),
    [
        (True, "1", True),
        (True, "", False),
        (True, "0", False),
        (True, "true", False),
        (True, " 1", False),
        (False, "1", False),
        (False, "", False),
    ],
)
def test_live_run_needs_both_switches(live: bool, value: str, allowed: bool) -> None:
    assert live_run_allowed(live, {LIVE_FLAG: value}) is allowed
    assert live_run_allowed(live, {}) is False


def _run(
    tmp_path: Path, *arguments: str, env: dict[str, str] | None = None, **kwargs: Any
) -> tuple[int, Path, FakeTransport]:
    transport = kwargs.pop("transport", None) or FakeTransport()
    output = tmp_path / "classified.json"
    code = main(
        ["--output", str(output), *arguments],
        env=env if env is not None else {},
        transport=transport,
        today="2026-12-11",
        **kwargs,
    )
    return code, output, transport


def test_command_prints_the_estimate_and_makes_no_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, transport = _run(tmp_path)
    printed = capsys.readouterr().out
    assert code == 0
    assert transport.calls == []
    assert not output.exists()
    assert "findings to classify: 45" in printed
    assert "routed to gpt-4o: 19" in printed
    assert "ceiling with every retry: 1125 calls" in printed
    assert "enforced budget: $2.00" in printed
    assert f"No call was made. Pass --live with {LIVE_FLAG}=1 to run it." in printed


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


def test_live_command_classifies_everything_and_writes_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at_root: None, index: FindingsIndex
) -> None:
    code, output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    printed = capsys.readouterr().out
    assert code == 0
    assert len(transport.calls) == 45
    stored = load_classified(output)
    assert [entry.finding_id for entry in stored.classifications] == list(current_digests(index))
    assert stale_ids(stored, index) == []
    assert stored.generated_on == "2026-12-11"
    assert {record.model: record.calls for record in stored.usage} == {
        "gpt-4o": 19,
        "gpt-4o-mini": 26,
    }
    expected = 19 * PRICES["gpt-4o"].cost(500, 60) + 26 * PRICES["gpt-4o-mini"].cost(500, 60)
    assert stored.cost_usd == pytest.approx(expected, abs=1e-6)
    assert "Classified 45 findings in 45 calls" in printed
    assert "Wrote classified.json: 45 classifications" in printed
    assert str(Path.home()) not in "".join(prompt for _model, prompt in transport.calls)

    # A second run has nothing left to do and makes no call.
    again = FakeTransport()
    code, _output, _ = _run(tmp_path, "--live", env={LIVE_FLAG: "1"}, transport=again)
    assert code == 0
    assert again.calls == []
    assert "already has a classification" in capsys.readouterr().out
    assert load_classified(output) == stored

    # --all classifies every finding again and starts the usage count afresh.
    redo = FakeTransport()
    code, _output, _ = _run(tmp_path, "--live", "--all", env={LIVE_FLAG: "1"}, transport=redo)
    assert code == 0
    assert len(redo.calls) == 45
    assert load_classified(output).usage == stored.usage


def test_live_command_classifies_only_what_is_missing(
    tmp_path: Path, at_root: None, index: FindingsIndex
) -> None:
    output = tmp_path / "classified.json"
    write_classified(_classified_for(index, 40), output)
    code, _output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    assert code == 0
    assert len(transport.calls) == 5
    stored = load_classified(output)
    assert len(stored.classifications) == 45
    assert stored.classifications[0].rationale == "Recovers the signer."
    assert stored.classifications[44].rationale == "Recovers the signer and compares it."
    assert stored.cost_usd > 0.1


def test_live_command_stops_at_its_budget_and_reports_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at_root: None
) -> None:
    transport = FakeTransport(prompt_tokens=400_000)
    code, output, _ = _run(
        tmp_path, "--live", "--budget-usd", "0.05", env={LIVE_FLAG: "1"}, transport=transport
    )
    printed = capsys.readouterr().out
    assert code == 1
    stored = load_classified(output)
    # The first call is reported as 400,000 input tokens, which is 6 cents on the fast
    # model: over the 5 cents asked for, and far under the default budget.
    assert len(stored.classifications) == 1
    assert stored.cost_usd == pytest.approx(PRICES["gpt-4o-mini"].cost(400_000, 60))
    assert "stopped at the budget with 44 findings not attempted" in printed
    assert "enforced budget: $0.05" in printed
    assert len(transport.calls) == 1


def test_live_command_sends_every_prompt_through_the_path_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    at_root: None,
) -> None:
    # Treat a directory every prompt names as one of this machine's.
    monkeypatch.setattr("llm.corpus_classifier.local_directories", lambda: ("corpus/sources",))
    code, output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    assert code == 2
    assert transport.calls == []
    assert not output.exists()
    assert "a prompt names a directory of this machine" in capsys.readouterr().err


def test_live_command_reports_failures_and_exits_non_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at_root: None
) -> None:
    transport = FakeTransport("not JSON")
    code, output, _ = _run(
        tmp_path, "--live", "--budget-usd", "5", env={LIVE_FLAG: "1"}, transport=transport
    )
    printed = capsys.readouterr().out
    assert code == 1
    assert load_classified(output).classifications == []
    assert printed.count("  failed: ") == 45


@pytest.mark.parametrize("budget", ["0", "-1", "5.01", "nan", "inf"])
def test_command_refuses_a_budget_outside_the_limit(
    tmp_path: Path, budget: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, transport = _run(tmp_path, "--live", "--budget-usd", budget, env={LIVE_FLAG: "1"})
    assert code == 2
    assert transport.calls == []
    assert not output.exists()
    assert "budget must be above 0 and at most 5.00" in capsys.readouterr().err


def test_command_refuses_a_model_with_no_recorded_price(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("LLM_REASONING_MODEL", "some-new-model")
    code, output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    assert code == 2
    assert transport.calls == []
    assert not output.exists()
    assert "no price is recorded for model 'some-new-model'" in capsys.readouterr().err


def test_prune_command_removes_out_of_date_answers_without_a_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], index: FindingsIndex
) -> None:
    output = tmp_path / "classified.json"
    payload = _classified_for(index, 3).model_dump()
    payload["classifications"][0]["context_sha256"] = DIGEST
    write_classified(ClassifiedFindings.model_validate(payload), output)
    code, _output, transport = _run(tmp_path, "--prune")
    assert code == 0
    assert transport.calls == []
    assert len(load_classified(output).classifications) == 2
    assert "Removed 1 out-of-date classifications from classified.json" in capsys.readouterr().out


def test_prune_command_with_no_file_does_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, transport = _run(tmp_path, "--prune")
    assert code == 0
    assert not output.exists()
    assert transport.calls == []
    assert "no stored classifications to prune" in capsys.readouterr().out


def test_command_stops_on_a_stored_file_it_cannot_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "classified.json").write_text("{broken", encoding="utf-8")
    code, _output, transport = _run(tmp_path, "--live", env={LIVE_FLAG: "1"})
    assert code == 2
    assert transport.calls == []
    assert "invalid stored classifications" in capsys.readouterr().err


def test_live_command_stops_when_there_is_no_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    output = tmp_path / "classified.json"
    code = main(["--output", str(output), "--live"], env={LIVE_FLAG: "1"}, today="2026-12-11")
    assert code == 2
    assert not output.exists()
    assert "missing API key in environment variable LLM_API_KEY" in capsys.readouterr().err


# --- The published file --------------------------------------------------------------------


def test_published_classifications_match_the_stored_index(
    index: FindingsIndex, planned: list[PlannedSink]
) -> None:
    stored = load_classified()
    assert stale_ids(stored, index) == [], "run: python -m llm.corpus_classifier --prune"
    models = {item.finding_id: item.model for item in planned}
    order = list(current_digests(index))
    ids = [entry.finding_id for entry in stored.classifications]
    assert ids == [key for key in order if key in set(ids)]
    assert len(ids) >= 1
    for entry in stored.classifications:
        assert entry.model == models[entry.finding_id]
        assert entry.rationale, entry.finding_id
        assert entry.migration_guidance, entry.finding_id


def test_published_file_is_as_the_command_writes_it() -> None:
    stored = load_classified()
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_classified(stored)
    assert DEFAULT_OUTPUT.parent.name == "data"


def test_published_cost_is_inside_the_budget_and_follows_the_recorded_prices() -> None:
    stored = load_classified()
    assert 0 < stored.cost_usd <= DEFAULT_BUDGET_USD
    assert {record.model for record in stored.usage} <= set(PRICES)
    for record in stored.usage:
        assert record.calls >= 1
        by_tokens = PRICES[record.model].cost(record.prompt_tokens, record.completion_tokens)
        # A call with no reported tokens is charged its reservation, so the recorded
        # cost is never below what the tokens alone come to.
        assert record.cost_usd >= by_tokens - 1e-6


def test_published_text_has_no_markup_characters_to_misread() -> None:
    """The page writes the text with textContent. This only records what was stored."""
    stored = load_classified()
    for entry in stored.classifications:
        assert is_plain_text(entry.rationale) and is_plain_text(entry.migration_guidance)
        assert len(entry.rationale) <= MAX_TEXT_CHARS


# --- Settling --------------------------------------------------------------------------------


def _support(item: PlannedSink) -> SignerSupport:
    return signer_fields(item.sink)["signer_support"]


def _first_with(planned: list[PlannedSink], settled: bool) -> PlannedSink:
    """Return a finding of the tracked corpus the signer answer settles, or one it does not."""
    return next(item for item in planned if (_support(item) in SETTLED_DIFFICULTY) is settled)


def _unread(item: PlannedSink) -> PlannedSink:
    """Return the finding as a scan that read no route to it answers: nothing is settled.

    The scanner settles every finding of the tracked corpus, so a finding it leaves to the
    model has to be made.
    """
    sink: Any = {**item.sink, "signer_support": SignerSupport.NOT_REACHED.value}
    assert sink_difficulty(sink) is None
    return dataclasses.replace(item, sink=sink)


def _with_unread(planned: list[PlannedSink], unread: PlannedSink) -> list[PlannedSink]:
    return [unread if item.finding_id == unread.finding_id else item for item in planned]


@pytest.fixture
def open_item(planned: list[PlannedSink], monkeypatch: pytest.MonkeyPatch) -> PlannedSink:
    """One finding of the corpus left to the model, in the plan the command works from."""
    unread = _unread(_first_with(planned, settled=False))
    plan = _with_unread(planned, unread)
    monkeypatch.setattr(classifier_module, "plan_sinks", lambda *_args, **_kwargs: plan)
    return unread


def _entry(item: PlannedSink, **overrides: object) -> StoredClassification:
    return StoredClassification.model_validate(
        _stored(finding_id=item.finding_id, context_sha256=DIGEST, **overrides)
    )


def _file_of(*entries: StoredClassification) -> ClassifiedFindings:
    return ClassifiedFindings(
        generated_on="2026-12-01",
        usage=[StoredModelUsage.model_validate(_usage(cost_usd=0.1))],
        cost_usd=0.1,
        classifications=list(entries),
    )


def test_settle_gives_a_model_s_entry_the_value_the_scanner_settles(
    planned: list[PlannedSink],
) -> None:
    item = _first_with(planned, settled=True)
    support = _support(item)
    before = _file_of(_entry(item, migration_difficulty="MEDIUM", rationale="Kept."))
    after = settle(before, planned)
    (entry,) = after.classifications
    assert entry.difficulty_by is DifficultySource.SCANNER
    assert entry.migration_difficulty is SETTLED_DIFFICULTY[support]
    assert entry.difficulty_reason == SETTLED_DIFFICULTY_REASONS[support]
    # Everything the model wrote beside the difficulty is kept.
    assert (entry.usage_category, entry.rationale, entry.model) == (
        UsageCategory.AUTH_SIGNER_CHECK,
        "Kept.",
        "gpt-4o-mini",
    )
    assert (entry.finding_id, entry.context_sha256) == (item.finding_id, DIGEST)
    assert (after.generated_on, after.usage, after.cost_usd) == (
        before.generated_on,
        before.usage,
        before.cost_usd,
    )


def test_settle_keeps_a_model_s_entry_the_scanner_does_not_settle(
    planned: list[PlannedSink],
) -> None:
    item = _unread(_first_with(planned, settled=False))
    before = _file_of(_entry(item, migration_difficulty="HIGH"))
    assert settle(before, _with_unread(planned, item)) == before
    # With today's scan of the same finding the kind of line settles it.
    (entry,) = settle(before, planned).classifications
    assert entry.difficulty_by is DifficultySource.SCANNER
    assert sink_difficulty(_first_with(planned, settled=False).sink) == (
        entry.migration_difficulty,
        entry.difficulty_reason,
    )


def test_settle_replaces_a_settled_value_the_scanner_now_settles_otherwise(
    planned: list[PlannedSink],
) -> None:
    item = _first_with(planned, settled=True)
    support = _support(item)
    other = next(each for each in SETTLED_DIFFICULTY if each is not support)
    stale = StoredClassification.model_validate(
        _settled(other, finding_id=item.finding_id, context_sha256=DIGEST)
    )
    (entry,) = settle(_file_of(stale), planned).classifications
    assert entry.migration_difficulty is SETTLED_DIFFICULTY[support]
    assert entry.difficulty_reason == SETTLED_DIFFICULTY_REASONS[support]


def test_settle_drops_an_entry_the_scanner_no_longer_settles(planned: list[PlannedSink]) -> None:
    """Its model's value was replaced, so there is nothing left to show: classify it again."""
    open_item = _unread(_first_with(planned, settled=False))
    kept_item = _first_with(planned, settled=True)
    once_settled = StoredClassification.model_validate(
        _settled(SignerSupport.KEY_ONLY, finding_id=open_item.finding_id, context_sha256=DIGEST)
    )
    after = settle(_file_of(once_settled, _entry(kept_item)), _with_unread(planned, open_item))
    assert [entry.finding_id for entry in after.classifications] == [kept_item.finding_id]


def test_settle_leaves_an_entry_for_a_finding_that_is_gone(planned: list[PlannedSink]) -> None:
    """Removing out-of-date entries is what --prune is for."""
    gone = StoredClassification.model_validate(_stored(finding_id="gone:rev:Gone.sol:1:ecrecover"))
    settled_gone = StoredClassification.model_validate(
        _settled(SignerSupport.KEY_ONLY, finding_id="gone:rev:Gone.sol:2:ecrecover")
    )
    before = _file_of(gone, settled_gone)
    assert settle(before, planned) == before
    assert settle(before, []) == before


def test_settle_twice_changes_nothing_more(planned: list[PlannedSink]) -> None:
    entries = [_entry(item, migration_difficulty="MEDIUM") for item in planned]
    once = settle(_file_of(*entries), planned)
    assert settle(once, planned) == once
    assert [entry.finding_id for entry in once.classifications] == [
        item.finding_id for item in planned
    ]
    by_scanner = [entry for entry in once.classifications if entry.difficulty_by == "SCANNER"]
    by_signer = sum(_support(item) in SETTLED_DIFFICULTY for item in planned)
    # Every finding of the tracked corpus is settled: by the signer answer or by its kind.
    assert 0 < by_signer < len(by_scanner) == len(planned)
    for item, entry in zip(planned, once.classifications, strict=True):
        assert sink_difficulty(item.sink) == (entry.migration_difficulty, entry.difficulty_reason)


def test_settle_twice_changes_nothing_more_where_a_finding_is_left_to_the_model(
    planned: list[PlannedSink],
) -> None:
    unread = _unread(_first_with(planned, settled=False))
    plan = _with_unread(planned, unread)
    entries = [_entry(item, migration_difficulty="MEDIUM") for item in plan]
    once = settle(_file_of(*entries), plan)
    assert settle(once, plan) == once
    by_model = [entry for entry in once.classifications if entry.difficulty_by == "MODEL"]
    assert [entry.finding_id for entry in by_model] == [unread.finding_id]
    assert by_model[0].migration_difficulty is MigrationDifficulty.MEDIUM


def test_settle_command_rewrites_the_file_without_a_call(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    planned: list[PlannedSink],
    open_item: PlannedSink,
) -> None:
    output = tmp_path / "classified.json"
    settled_item = _first_with(planned, settled=True)
    once_settled = StoredClassification.model_validate(
        _settled(SignerSupport.KEY_ONLY, finding_id=open_item.finding_id, context_sha256=DIGEST)
    )
    order = {item.finding_id: place for place, item in enumerate(planned)}
    entries = sorted(
        [_entry(settled_item), once_settled], key=lambda entry: order[entry.finding_id]
    )
    write_classified(_file_of(*entries), output)
    code, _output, transport = _run(tmp_path, "--settle")
    assert code == 0
    assert transport.calls == []
    (entry,) = load_classified(output).classifications
    assert entry.finding_id == settled_item.finding_id
    assert entry.difficulty_by is DifficultySource.SCANNER
    printed = capsys.readouterr().out
    assert (
        "1 of 1 difficulties are settled by the scanner in classified.json; "
        "1 classifications were dropped" in printed
    )
    assert output.read_text(encoding="utf-8") == render_classified(load_classified(output))


def test_settle_command_counts_only_what_the_scanner_settles(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    planned: list[PlannedSink],
    open_item: PlannedSink,
) -> None:
    output = tmp_path / "classified.json"
    order = {item.finding_id: place for place, item in enumerate(planned)}
    entries = sorted(
        [_entry(_first_with(planned, settled=True)), _entry(open_item)],
        key=lambda entry: order[entry.finding_id],
    )
    write_classified(_file_of(*entries), output)
    code, _output, transport = _run(tmp_path, "--settle")
    assert code == 0 and transport.calls == []
    assert (
        "1 of 2 difficulties are settled by the scanner in classified.json; "
        "0 classifications were dropped" in capsys.readouterr().out
    )
    sources = [entry.difficulty_by.value for entry in load_classified(output).classifications]
    assert sorted(sources) == ["MODEL", "SCANNER"]


def test_settle_command_needs_no_switch_and_no_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, open_item: PlannedSink
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    output = tmp_path / "classified.json"
    write_classified(_file_of(_entry(open_item)), output)
    before = output.read_text(encoding="utf-8")
    assert main(["--output", str(output), "--settle"], env={}, today="2026-12-11") == 0
    assert output.read_text(encoding="utf-8") == before


def test_settle_command_settles_a_model_s_entry_by_the_kind_of_its_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], planned: list[PlannedSink]
) -> None:
    """With the corpus as it is scanned, a line that checks no signer is settled too."""
    item = _first_with(planned, settled=False)
    assert _support(item) is SignerSupport.NOT_APPLICABLE
    output = tmp_path / "classified.json"
    write_classified(_file_of(_entry(item, migration_difficulty="LOW")), output)
    code, _output, transport = _run(tmp_path, "--settle")
    assert code == 0 and transport.calls == []
    (entry,) = load_classified(output).classifications
    assert entry.difficulty_by is DifficultySource.SCANNER
    assert (entry.migration_difficulty, entry.difficulty_reason) == sink_difficulty(item.sink)
    assert entry.migration_difficulty is not MigrationDifficulty.LOW
    assert (
        "1 of 1 difficulties are settled by the scanner in classified.json; "
        "0 classifications were dropped" in capsys.readouterr().out
    )


def test_settle_command_with_no_file_does_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, transport = _run(tmp_path, "--settle")
    assert code == 0
    assert not output.exists()
    assert transport.calls == []
    assert "no stored classifications to settle" in capsys.readouterr().out


def test_settle_command_stops_on_a_file_written_before_the_field_existed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    payload = _file()
    assert payload["classifications"], "the builder holds one classification"
    for entry in payload["classifications"]:  # type: ignore[union-attr]
        del entry["difficulty_by"]
    (tmp_path / "classified.json").write_text(json.dumps(payload), encoding="utf-8")
    code, output, transport = _run(tmp_path, "--settle")
    assert code == 2
    assert transport.calls == []
    assert "invalid stored classifications" in capsys.readouterr().err
    assert "difficulty_by" not in output.read_text(encoding="utf-8")


def test_live_command_stores_who_decided_each_difficulty(
    tmp_path: Path, planned: list[PlannedSink]
) -> None:
    """The fake model gives one difficulty throughout; the scanner's stands where it settles."""
    env = {LIVE_FLAG: "1", "LLM_API_KEY": "sk-test"}
    code, output, _transport = _run(tmp_path, "--live", env=env)
    assert code == 0
    stored = load_classified(output)
    said = MigrationDifficulty(json.loads(ANSWER)["migration_difficulty"])
    sinks = {item.finding_id: item.sink for item in planned}
    assert len(stored.classifications) == len(planned)
    # The scanner settles every finding of the tracked corpus, whatever the model says.
    for entry in stored.classifications:
        assert entry.difficulty_by is DifficultySource.SCANNER
        assert (entry.migration_difficulty, entry.difficulty_reason) == sink_difficulty(
            sinks[entry.finding_id]
        )
    assert any(entry.migration_difficulty is not said for entry in stored.classifications)
    assert settle(stored, planned) == stored


def test_live_command_keeps_the_model_s_difficulty_where_the_scanner_settles_none(
    tmp_path: Path, planned: list[PlannedSink], open_item: PlannedSink
) -> None:
    env = {LIVE_FLAG: "1", "LLM_API_KEY": "sk-test"}
    code, output, _transport = _run(tmp_path, "--live", env=env)
    assert code == 0
    said = MigrationDifficulty(json.loads(ANSWER)["migration_difficulty"])
    by_model = [
        entry
        for entry in load_classified(output).classifications
        if entry.difficulty_by is DifficultySource.MODEL
    ]
    assert [entry.finding_id for entry in by_model] == [open_item.finding_id]
    assert (by_model[0].migration_difficulty, by_model[0].difficulty_reason) == (said, "")


# --- The published file, settled ---------------------------------------------------------------


def test_published_difficulties_are_what_the_scanner_settles_now(
    planned: list[PlannedSink],
) -> None:
    stored = load_classified()
    assert settle(stored, planned) == stored, "run: python -m llm.corpus_classifier --settle"
    sinks = {item.finding_id: item.sink for item in planned}
    for entry in stored.classifications:
        # No published difficulty is a model's estimate.
        assert entry.difficulty_by is DifficultySource.SCANNER
        assert (entry.migration_difficulty, entry.difficulty_reason) == sink_difficulty(
            sinks[entry.finding_id]
        )
        support = _support(next(item for item in planned if item.finding_id == entry.finding_id))
        if support in SETTLED_DIFFICULTY:
            assert entry.difficulty_reason == SETTLED_DIFFICULTY_REASONS[support]
        else:
            assert support is SignerSupport.NOT_APPLICABLE
            assert entry.difficulty_reason in SETTLED_WITHOUT_SIGNER_REASONS.values()


def test_published_difficulties_by_who_decided_them(planned: list[PlannedSink]) -> None:
    stored = load_classified()
    counts = Counter(
        (entry.difficulty_by.value, entry.migration_difficulty.value)
        for entry in stored.classifications
    )
    assert counts == {
        ("SCANNER", "HIGH"): 17,
        ("SCANNER", "UNKNOWN"): 11,
        ("SCANNER", "MEDIUM"): 10,
        ("SCANNER", "LOW"): 7,
    }
    by_kind = Counter(
        (entry.migration_difficulty.value)
        for entry in stored.classifications
        if entry.difficulty_reason in SETTLED_WITHOUT_SIGNER_REASONS.values()
    )
    assert by_kind == {"MEDIUM": 10, "HIGH": 4, "UNKNOWN": 3}
    supports = Counter(_support(item).value for item in planned)
    assert supports == {
        "NOT_APPLICABLE": 17,
        "KEY_ONLY": 11,
        "CALLERS_UNKNOWN": 8,
        "KEY_OR_CONTRACT": 7,
        "CALLEE_DECIDES": 2,
    }


def test_published_lines_of_one_function_have_one_difficulty(planned: list[PlannedSink]) -> None:
    """The three Safe checks were HIGH, HIGH and MEDIUM when two models answered them."""
    stored = {entry.finding_id: entry for entry in load_classified().classifications}
    safe = [
        stored[item.finding_id]
        for item in planned
        if str(item.sink["file_path"]).endswith("/Safe.sol") and item.finding_id in stored
    ]
    assert len(safe) >= 3
    assert len({entry.model for entry in safe}) == 2
    assert {entry.migration_difficulty for entry in safe} == {MigrationDifficulty.LOW}
    assert {entry.difficulty_by for entry in safe} == {DifficultySource.SCANNER}
