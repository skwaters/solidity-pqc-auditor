"""Tests for the measurement of the classifiers against hand labels."""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from evals import classification_accuracy as accuracy
from evals.classification_accuracy import (
    FIRST_RUN_PATH,
    LABELS_PATH,
    SECOND_RUN_PATH,
    SETTLED_BY_KIND_FROM,
    STORED_RUNS,
    THIRD_RUN_PATH,
    AccuracyError,
    AccuracyRun,
    Agreement,
    Answer,
    Arm,
    DifficultyScore,
    FindingKey,
    MockTransport,
    Mode,
    UsageLabel,
    UsageLabels,
    UsageScore,
    agreement,
    check_labels_cover,
    check_labels_fit_scanner,
    difficulty_counts,
    format_scores,
    golden_keys,
    load_labels,
    load_run,
    made_by_kind,
    main,
    mode_agreement,
    one_call_each_usd,
    prompts_digest,
    render_run,
    routed_answers,
    run_accuracy,
    run_arm,
    score_difficulty,
    score_usage,
    settled_by_scanner,
    settled_for_run,
    sink_key,
)
from evals.live_eval import golden_files
from pydantic import ValidationError

from llm.classifier import (
    Completion,
    ModelRouterConfig,
    OpenAICompatibleClient,
    select_model,
)
from llm.corpus_classifier import MAX_REASON_CHARS, MAX_TEXT_CHARS, LocalPathError
from llm.metered import MAX_BUDGET_USD, PRICES, BudgetExceededError, UnpricedModelError
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    SETTLED_WITHOUT_SIGNER,
    SETTLED_WITHOUT_SIGNER_REASONS,
    MigrationDifficulty,
    SignerSupport,
    UsageCategory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
NOTES = REPO_ROOT / "evals" / "classification" / "README.md"
FIRST_RUN_SHA256 = "7bd614dfaf15e862de3531bb26aa7424da2d2b45af8e2eb30465ad69c4336c93"
MINI = "gpt-4o-mini"
BIG = "gpt-4o"
LIVE_ENV = {"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "sk-test"}


# --- Builders ----------------------------------------------------------------------------


def label_fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "file": "A.sol",
        "line_number": 3,
        "matched_pattern": "ecrecover",
        "usage_category": "AUTH_SIGNER_CHECK",
        "also_accepted": [],
        "reason": "Recovers a signer.",
        "migration_difficulty": "HIGH",
        "difficulty_also_accepted": [],
        "difficulty_reason": "Only a key holder can sign.",
    }
    fields.update(changes)
    return fields


def labels_fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "labelled_on": "2026-12-22",
        "blind": False,
        "difficulty_blind": True,
        "labels": [
            label_fields(),
            label_fields(
                line_number=9,
                usage_category="OTHER",
                also_accepted=["TOKEN_PERMIT"],
                migration_difficulty="MEDIUM",
                difficulty_also_accepted=["UNKNOWN"],
            ),
            label_fields(
                file="B.sol", usage_category="MULTISIG_THRESHOLD", migration_difficulty="LOW"
            ),
        ],
    }
    fields.update(changes)
    return fields


def answer_fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "file": "A.sol",
        "line_number": 3,
        "matched_pattern": "ecrecover",
        "routed": True,
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "HIGH",
        "rationale": "Recovers a signer.",
        "migration_guidance": "Replace the check.",
        "failure": "",
    }
    fields.update(changes)
    return fields


def failed_fields(**changes: Any) -> dict[str, Any]:
    return answer_fields(
        usage_category=None,
        migration_difficulty=None,
        rationale="",
        migration_guidance="",
        failure="ClassificationError: no answer",
        **changes,
    )


KEYS = [("A.sol", 3), ("A.sol", 9), ("B.sol", 3)]


def arm_fields(
    mode: str = "full",
    model: str = MINI,
    *,
    routed: tuple[bool, bool, bool] = (True, False, True),
    usage: tuple[str | None, ...] = ("AUTH_SIGNER_CHECK", "OTHER", "MULTISIG_THRESHOLD"),
    difficulty: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW"),
    **changes: Any,
) -> dict[str, Any]:
    answers = []
    for (file, line), is_routed, category, level in zip(
        KEYS, routed, usage, difficulty, strict=True
    ):
        if category is None:
            answers.append(failed_fields(file=file, line_number=line, routed=is_routed))
        else:
            answers.append(
                answer_fields(
                    file=file,
                    line_number=line,
                    routed=is_routed,
                    usage_category=category,
                    migration_difficulty=level,
                )
            )
    fields: dict[str, Any] = {
        "mode": mode,
        "model": model,
        "calls": 3,
        "prompt_tokens": 300,
        "completion_tokens": 60,
        "cost_usd": 0.01,
        "answers": answers,
    }
    fields.update(changes)
    return fields


def run_fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "run_on": "2026-12-22",
        "prompts_sha256": "a" * 64,
        "arms": [
            arm_fields("full", MINI, routed=(True, False, True)),
            arm_fields(
                "full",
                BIG,
                routed=(False, True, False),
                usage=("TOKEN_PERMIT", "TOKEN_PERMIT", "MULTISIG_THRESHOLD"),
                difficulty=("HIGH", "HIGH", "HIGH"),
            ),
        ],
    }
    fields.update(changes)
    return fields


@pytest.fixture(scope="module")
def labels() -> UsageLabels:
    return load_labels()


@pytest.fixture(scope="module")
def first_run() -> AccuracyRun:
    return load_run(FIRST_RUN_PATH)


@pytest.fixture(scope="module")
def notes() -> str:
    return NOTES.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def readme() -> str:
    return (REPO_ROOT / "README.md").read_text(encoding="utf-8")


def small_labels() -> UsageLabels:
    return UsageLabels.model_validate(labels_fields())


SMALL_SETTLED: dict[FindingKey, MigrationDifficulty] = {
    ("B.sol", 3, "ecrecover"): MigrationDifficulty.LOW
}
SMALL_BY_MODEL = {("A.sol", 3, "ecrecover"), ("A.sol", 9, "ecrecover")}


def small_run(**changes: Any) -> AccuracyRun:
    return AccuracyRun.model_validate(run_fields(**changes))


# --- A label -----------------------------------------------------------------------------


def test_a_label_is_read() -> None:
    label = UsageLabel.model_validate(label_fields(also_accepted=["OTHER"]))
    assert label.key == ("A.sol", 3, "ecrecover")
    assert label.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert label.accepts(UsageCategory.AUTH_SIGNER_CHECK)
    assert label.accepts(UsageCategory.OTHER)
    assert not label.accepts(UsageCategory.TOKEN_PERMIT)
    assert label.migration_difficulty is MigrationDifficulty.HIGH
    assert label.difficulty_reason == "Only a key holder can sign."


def test_a_label_accepts_a_second_difficulty_only_when_it_names_one() -> None:
    label = UsageLabel.model_validate(label_fields(difficulty_also_accepted=["UNKNOWN"]))
    assert [level for level in MigrationDifficulty if label.accepts_difficulty(level)] == [
        MigrationDifficulty.HIGH,
        MigrationDifficulty.UNKNOWN,
    ]
    fields = label_fields()
    del fields["difficulty_also_accepted"]
    alone = UsageLabel.model_validate(fields)
    assert alone.difficulty_also_accepted == []
    assert [level for level in MigrationDifficulty if alone.accepts_difficulty(level)] == [
        MigrationDifficulty.HIGH
    ]


def test_a_label_may_accept_every_other_difficulty() -> None:
    others = [level.value for level in MigrationDifficulty if level.value != "HIGH"]
    label = UsageLabel.model_validate(label_fields(difficulty_also_accepted=others))
    assert all(label.accepts_difficulty(level) for level in MigrationDifficulty)


def test_a_label_accepts_nothing_else_by_default() -> None:
    fields = label_fields()
    del fields["also_accepted"]
    label = UsageLabel.model_validate(fields)
    assert label.also_accepted == []
    assert [category for category in UsageCategory if label.accepts(category)] == [
        UsageCategory.AUTH_SIGNER_CHECK
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"file": ""},
        {"file": "A.txt"},
        {"file": "../A.sol"},
        {"file": "dir/A.sol"},
        {"file": "A.sol\n"},
        {"file": "A" * 61 + ".sol"},
        {"file": None},
        {"line_number": 0},
        {"line_number": -1},
        {"line_number": 1_000_001},
        {"line_number": "three"},
        {"line_number": None},
        {"matched_pattern": ""},
        {"matched_pattern": "x" * 61},
        {"matched_pattern": "a\nb"},
        {"matched_pattern": " padded"},
        {"matched_pattern": None},
        {"usage_category": "NOT_A_CATEGORY"},
        {"usage_category": "auth_signer_check"},
        {"usage_category": None},
        {"also_accepted": ["NOT_A_CATEGORY"]},
        {"also_accepted": ["OTHER", "OTHER"]},
        {"also_accepted": ["AUTH_SIGNER_CHECK"]},
        {
            "also_accepted": [
                "ZK_PROOF_VERIFICATION",
                "TOKEN_PERMIT",
                "MULTISIG_THRESHOLD",
                "OTHER",
                "OTHER",
            ]
        },
        {"also_accepted": "OTHER"},
        {"also_accepted": None},
        {"reason": ""},
        {"reason": "x" * 401},
        {"reason": "two\nlines"},
        {"reason": "hidden\u202eorder"},
        {"reason": None},
        {"migration_difficulty": "NOT_A_DIFFICULTY"},
        {"migration_difficulty": "high"},
        {"migration_difficulty": ""},
        {"migration_difficulty": None},
        {"difficulty_also_accepted": ["NOT_A_DIFFICULTY"]},
        {"difficulty_also_accepted": ["LOW", "LOW"]},
        {"difficulty_also_accepted": ["HIGH"]},
        {"difficulty_also_accepted": ["LOW", "MEDIUM", "UNKNOWN", "LOW"]},
        {"difficulty_also_accepted": "LOW"},
        {"difficulty_also_accepted": None},
        {"difficulty_reason": ""},
        {"difficulty_reason": "x" * 401},
        {"difficulty_reason": "two\nlines"},
        {"difficulty_reason": "hidden\u202eorder"},
        {"difficulty_reason": None},
        {"extra": 1},
    ],
)
def test_a_bad_label_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        UsageLabel.model_validate(label_fields(**changes))


@pytest.mark.parametrize(
    "missing",
    [
        "file",
        "line_number",
        "matched_pattern",
        "usage_category",
        "reason",
        "migration_difficulty",
        "difficulty_reason",
    ],
)
def test_a_label_needs_every_field(missing: str) -> None:
    fields = label_fields()
    del fields[missing]
    with pytest.raises(ValidationError):
        UsageLabel.model_validate(fields)


def test_a_label_may_accept_every_other_category() -> None:
    others = [c.value for c in UsageCategory if c is not UsageCategory.AUTH_SIGNER_CHECK]
    label = UsageLabel.model_validate(label_fields(also_accepted=others))
    assert all(label.accepts(category) for category in UsageCategory)


@pytest.mark.parametrize(
    ("field", "values"),
    [
        ("also_accepted", ["OTHER", "TOKEN_PERMIT", "MULTISIG_THRESHOLD", "OTHER", "OTHER"]),
        ("difficulty_also_accepted", ["LOW", "MEDIUM", "UNKNOWN", "LOW"]),
    ],
)
def test_a_list_of_accepted_values_longer_than_the_other_values_is_refused_for_its_length(
    field: str, values: list[str]
) -> None:
    with pytest.raises(ValidationError) as caught:
        UsageLabel.model_validate(label_fields(**{field: values}))
    assert [(error["type"], error["loc"]) for error in caught.value.errors()] == [
        ("too_long", (field,))
    ]


def test_a_reason_of_400_characters_is_read() -> None:
    label = UsageLabel.model_validate(label_fields(reason="x" * 400, difficulty_reason="y" * 400))
    assert len(label.reason) == len(label.difficulty_reason) == 400


# --- The label file ----------------------------------------------------------------------


def test_labels_round_trip_through_json() -> None:
    labels = small_labels()
    assert UsageLabels.model_validate_json(labels.model_dump_json()) == labels


def test_labels_by_key() -> None:
    by_key = small_labels().by_key()
    assert list(by_key) == [
        ("A.sol", 3, "ecrecover"),
        ("A.sol", 9, "ecrecover"),
        ("B.sol", 3, "ecrecover"),
    ]
    assert by_key[("B.sol", 3, "ecrecover")].usage_category is UsageCategory.MULTISIG_THRESHOLD


@pytest.mark.parametrize(
    "changes",
    [
        {"labelled_on": "22 December 2026"},
        {"labelled_on": "2026-13-01"},
        {"labelled_on": "2026-12-22T00:00:00"},
        {"labelled_on": "20261222"},
        {"labelled_on": "2026-W52-2"},
        {"labelled_on": ""},
        {"labelled_on": None},
        {"blind": None},
        {"blind": "perhaps"},
        {"difficulty_blind": None},
        {"difficulty_blind": "perhaps"},
        {"labels": []},
        {"labels": None},
        {"labels": [label_fields(), label_fields()]},
        {"labels": [label_fields(line_number=9), label_fields(line_number=3)]},
        {"labels": [label_fields(file="B.sol"), label_fields(file="A.sol")]},
        {"labels": [label_fields(matched_pattern="b"), label_fields(matched_pattern="a")]},
        {"extra": True},
    ],
)
def test_a_bad_label_file_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        UsageLabels.model_validate(labels_fields(**changes))


@pytest.mark.parametrize("missing", ["labelled_on", "blind", "difficulty_blind", "labels"])
def test_a_label_file_needs_every_field(missing: str) -> None:
    fields = labels_fields()
    del fields[missing]
    with pytest.raises(ValidationError):
        UsageLabels.model_validate(fields)


def test_too_many_labels_are_refused() -> None:
    many = [label_fields(line_number=line) for line in range(1, 502)]
    with pytest.raises(ValidationError):
        UsageLabels.model_validate(labels_fields(labels=many))
    UsageLabels.model_validate(labels_fields(labels=many[:500]))


def test_load_labels_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(AccuracyError, match="invalid usage labels"):
        load_labels(tmp_path / "none.json")


@pytest.mark.parametrize("text", ["", "not json", "[]", "{}", '{"labels": 1}'])
def test_load_labels_reports_a_bad_file(tmp_path: Path, text: str) -> None:
    path = tmp_path / "labels.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(AccuracyError, match="invalid usage labels"):
        load_labels(path)


def test_labels_must_cover_exactly_the_findings() -> None:
    labels = small_labels()
    keys = list(labels.by_key())
    check_labels_cover(labels, keys)
    check_labels_cover(labels, list(reversed(keys)))
    with pytest.raises(AccuracyError, match="1 without a label, 0 labels without a finding"):
        check_labels_cover(labels, [*keys, ("C.sol", 1, "ecrecover")])
    with pytest.raises(AccuracyError, match="0 without a label, 1 labels without a finding"):
        check_labels_cover(labels, keys[:2])
    with pytest.raises(AccuracyError, match="1 without a label, 1 labels without a finding"):
        check_labels_cover(labels, [*keys[:2], ("B.sol", 4, "ecrecover")])
    with pytest.raises(AccuracyError, match="same file, line and pattern"):
        check_labels_cover(labels, [*keys, keys[0]])


# --- The committed labels ----------------------------------------------------------------


def test_committed_labels_cover_a_fresh_scan(labels: UsageLabels) -> None:
    keys = golden_keys(golden_files())
    assert len(keys) == 20
    check_labels_cover(labels, keys)
    assert [label.key for label in labels.labels] == sorted(keys)


def test_committed_labels_say_what_they_are(labels: UsageLabels) -> None:
    assert labels.labelled_on == "2026-12-22"
    assert labels.blind is False
    assert LABELS_PATH == REPO_ROOT / "evals" / "golden_dataset" / "expected_usage.json"


def test_committed_labels_by_category(labels: UsageLabels, notes: str) -> None:
    counts = Counter(label.usage_category for label in labels.labels)
    assert counts == {
        UsageCategory.AUTH_SIGNER_CHECK: 10,
        UsageCategory.MULTISIG_THRESHOLD: 3,
        UsageCategory.ZK_PROOF_VERIFICATION: 3,
        UsageCategory.OTHER: 3,
        UsageCategory.TOKEN_PERMIT: 1,
    }
    assert (
        "The labels name 10 as `AUTH_SIGNER_CHECK`, 3 as `MULTISIG_THRESHOLD`, 3 as "
        "`ZK_PROOF_VERIFICATION`, 3 as `OTHER` and 1 as `TOKEN_PERMIT`." in notes
    )
    files = {label.file for label in labels.labels}
    assert f"The {len(labels.labels)} findings are in {len(files)} fixture files." in notes
    in_one = max(Counter(label.file for label in labels.labels).values())
    assert f"{in_one} of the 20 are in one library" in notes


def test_only_the_bls_stub_accepts_other_categories(labels: UsageLabels, notes: str) -> None:
    open_labels = [label for label in labels.labels if label.also_accepted]
    assert [label.key for label in open_labels] == [
        ("BLS12Verifier.sol", 6, "0x0b"),
        ("BLS12Verifier.sol", 7, "0x10"),
    ]
    for label in open_labels:
        assert label.usage_category is UsageCategory.OTHER
        assert set(label.also_accepted) == {
            UsageCategory.AUTH_SIGNER_CHECK,
            UsageCategory.ZK_PROOF_VERIFICATION,
        }
    assert "For two findings the label accepts other categories too" in notes
    assert "`AUTH_SIGNER_CHECK` and `ZK_PROOF_VERIFICATION` are accepted" in notes


def test_the_safe_labels_are_the_specific_category(labels: UsageLabels, notes: str) -> None:
    safe = [label for label in labels.labels if label.file == "Safe.sol"]
    assert [label.line_number for label in safe] == [315, 325, 329]
    for label in safe:
        assert label.usage_category is UsageCategory.MULTISIG_THRESHOLD
        assert label.also_accepted == []
        assert "checkNSignatures" in label.reason
    source = (REPO_ROOT / "evals" / "golden_dataset" / "Safe.sol").read_text(encoding="utf-8")
    assert "function checkNSignatures(" in source
    assert "The label takes the more specific category and does not accept the other." in notes


def test_each_label_names_a_line_of_its_fixture(labels: UsageLabels) -> None:
    for label in labels.labels:
        lines = (
            (REPO_ROOT / "evals" / "golden_dataset" / label.file).read_text("utf-8").splitlines()
        )
        assert label.line_number <= len(lines)
        assert lines[label.line_number - 1].strip()


def test_notes_say_who_wrote_the_labels(labels: UsageLabels, notes: str, readme: str) -> None:
    assert labels.blind is False
    assert "The labels were written on 22 December 2026 by an AI model" in notes
    assert "They are not blind" in notes
    assert "Nobody else has checked them." in notes
    assert "written by an AI model after it had read one run's answers" in readme
    assert "nobody else has checked them" in readme


# --- An answer ---------------------------------------------------------------------------


def test_an_answer_and_a_failure_are_read() -> None:
    answer = Answer.model_validate(answer_fields())
    assert answer.classified
    assert answer.key == ("A.sol", 3, "ecrecover")
    failed = Answer.model_validate(failed_fields())
    assert not failed.classified
    assert failed.failure == "ClassificationError: no answer"


def test_an_answer_may_omit_its_texts() -> None:
    fields = answer_fields()
    for name in ("rationale", "migration_guidance", "failure"):
        del fields[name]
    answer = Answer.model_validate(fields)
    assert (answer.rationale, answer.migration_guidance, answer.failure) == ("", "", "")


def test_a_failure_may_omit_the_answer_fields() -> None:
    failed = Answer.model_validate(
        {
            "file": "A.sol",
            "line_number": 3,
            "matched_pattern": "ecrecover",
            "routed": False,
            "failure": "ClassificationError: no answer",
        }
    )
    assert failed.usage_category is None
    assert failed.migration_difficulty is None


@pytest.mark.parametrize(
    "changes",
    [
        {"failure": "also failed"},
        {"usage_category": None},
        {"migration_difficulty": None},
        {"usage_category": None, "migration_difficulty": None},
        {"usage_category": "NOT_A_CATEGORY"},
        {"migration_difficulty": "EASY"},
        {"routed": None},
        {"routed": "yes please"},
        {"rationale": "x" * (MAX_TEXT_CHARS + 1)},
        {"migration_guidance": "x" * (MAX_TEXT_CHARS + 1)},
        {"rationale": "two\nlines"},
        {"migration_guidance": "hidden\u202eorder"},
        {"rationale": " padded"},
        {"rationale": None},
        {"file": "../A.sol"},
        {"line_number": 0},
        {"matched_pattern": ""},
        {"extra": 1},
    ],
)
def test_a_bad_answer_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Answer.model_validate(answer_fields(**changes))


@pytest.mark.parametrize(
    "changes",
    [
        {"failure": ""},
        {"failure": "x" * (MAX_REASON_CHARS + 1)},
        {"failure": "two\nlines"},
        {"rationale": "The model said this."},
        {"migration_guidance": "The model said this."},
        {"usage_category": "OTHER"},
        {"migration_difficulty": "HIGH"},
    ],
)
def test_a_bad_failure_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Answer.model_validate({**failed_fields(), **changes})


def test_an_answer_needs_routed() -> None:
    fields = answer_fields()
    del fields["routed"]
    with pytest.raises(ValidationError):
        Answer.model_validate(fields)


# --- An arm ------------------------------------------------------------------------------


def test_an_arm_is_read() -> None:
    arm = Arm.model_validate(arm_fields())
    assert arm.mode is Mode.FULL
    assert arm.keys() == [
        ("A.sol", 3, "ecrecover"),
        ("A.sol", 9, "ecrecover"),
        ("B.sol", 3, "ecrecover"),
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "deep"},
        {"mode": None},
        {"model": ""},
        {"model": "gpt 4o"},
        {"model": "-gpt"},
        {"model": "g" * 101},
        {"model": "gpt-4o\n"},
        {"calls": -1},
        {"calls": 100_001},
        {"calls": 1.5},
        {"prompt_tokens": -1},
        {"prompt_tokens": 100_000_001},
        {"completion_tokens": -1},
        {"completion_tokens": 100_000_001},
        {"cost_usd": -0.01},
        {"cost_usd": MAX_BUDGET_USD + 0.01},
        {"cost_usd": float("nan")},
        {"cost_usd": None},
        {"answers": []},
        {"answers": None},
        {"answers": [answer_fields(), answer_fields()]},
        {"extra": 1},
    ],
)
def test_a_bad_arm_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Arm.model_validate(arm_fields(**changes))


@pytest.mark.parametrize(
    "missing",
    ["mode", "model", "calls", "prompt_tokens", "completion_tokens", "cost_usd", "answers"],
)
def test_an_arm_needs_every_field(missing: str) -> None:
    fields = arm_fields()
    del fields[missing]
    with pytest.raises(ValidationError):
        Arm.model_validate(fields)


def test_an_arm_holds_at_most_500_answers() -> None:
    many = [answer_fields(line_number=line) for line in range(1, 502)]
    with pytest.raises(ValidationError):
        Arm.model_validate(arm_fields(answers=many))
    Arm.model_validate(arm_fields(answers=many[:500]))


# --- A run -------------------------------------------------------------------------------


def test_a_run_round_trips_through_its_stored_form(tmp_path: Path) -> None:
    run = small_run()
    assert AccuracyRun.model_validate_json(run.model_dump_json()) == run
    path = tmp_path / "run.json"
    path.write_text(render_run(run), encoding="utf-8")
    assert load_run(path) == run
    assert render_run(run).endswith("}\n")
    assert json.loads(render_run(run))["run_on"] == "2026-12-22"


def test_a_run_adds_up_its_arms() -> None:
    run = small_run()
    assert run.calls == 6
    assert run.cost_usd == pytest.approx(0.02)
    assert run.modes() == [Mode.FULL]
    assert [arm.model for arm in run.arms_of(Mode.FULL)] == [MINI, BIG]
    assert run.arms_of(Mode.BASIC) == []
    assert run.keys() == [
        ("A.sol", 3, "ecrecover"),
        ("A.sol", 9, "ecrecover"),
        ("B.sol", 3, "ecrecover"),
    ]


def test_modes_are_listed_in_one_order() -> None:
    arms = [
        arm_fields("full", MINI, routed=(True, True, True)),
        arm_fields("basic", MINI, routed=(True, True, True)),
    ]
    assert small_run(arms=arms).modes() == [Mode.BASIC, Mode.FULL]


def _other_findings() -> dict[str, Any]:
    arm = arm_fields("full", BIG, routed=(False, True, False))
    arm["answers"][2] = answer_fields(file="C.sol", routed=False)
    return arm


def _other_order() -> dict[str, Any]:
    arm = arm_fields("full", BIG, routed=(False, True, False))
    arm["answers"] = [arm["answers"][1], arm["answers"][0], arm["answers"][2]]
    return arm


@pytest.mark.parametrize(
    "changes",
    [
        {"run_on": "yesterday"},
        {"run_on": "2026-02-30"},
        {"run_on": "20261222"},
        {"run_on": None},
        {"prompts_sha256": "a" * 63},
        {"prompts_sha256": "A" * 64},
        {"prompts_sha256": "g" * 64},
        {"prompts_sha256": "a" * 64 + "\n"},
        {"prompts_sha256": None},
        {"arms": []},
        {"arms": None},
        {"arms": [arm_fields("full", MINI, routed=(True, True, True))] * 2},
        # The same arm twice, routed so that every finding is still routed once.
        {
            "arms": [
                arm_fields("full", MINI, routed=(True, False, True)),
                arm_fields("full", MINI, routed=(False, True, False)),
            ]
        },
        {"arms": [arm_fields("full", MINI), _other_findings()]},
        {"arms": [arm_fields("full", MINI), _other_order()]},
        # A finding routed to neither model of the mode.
        {
            "arms": [
                arm_fields("full", MINI, routed=(True, False, True)),
                arm_fields("full", BIG, routed=(False, False, False)),
            ]
        },
        # A finding routed to both.
        {
            "arms": [
                arm_fields("full", MINI, routed=(True, False, True)),
                arm_fields("full", BIG, routed=(True, True, False)),
            ]
        },
        # One mode is routed correctly and the other is not.
        {
            "arms": [
                arm_fields("full", MINI, routed=(True, True, True)),
                arm_fields("basic", MINI, routed=(True, True, False)),
            ]
        },
        {"extra": 1},
    ],
)
def test_a_bad_run_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        AccuracyRun.model_validate(run_fields(**changes))


@pytest.mark.parametrize("missing", ["run_on", "prompts_sha256", "arms"])
def test_a_run_needs_every_field(missing: str) -> None:
    fields = run_fields()
    del fields[missing]
    with pytest.raises(ValidationError):
        AccuracyRun.model_validate(fields)


def test_a_run_holds_at_most_eight_arms() -> None:
    arms = [
        arm_fields(mode, f"model-{number}", routed=(number == 0,) * 3)
        for mode in ("basic", "full")
        for number in range(5)
    ]
    with pytest.raises(ValidationError):
        AccuracyRun.model_validate(run_fields(arms=arms))
    AccuracyRun.model_validate(run_fields(arms=arms[:4] + arms[5:9]))


def test_load_run_reports_a_missing_or_bad_file(tmp_path: Path) -> None:
    with pytest.raises(AccuracyError, match="invalid stored run none.json"):
        load_run(tmp_path / "none.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(AccuracyError, match="invalid stored run bad.json"):
        load_run(bad)
    bad.write_text(json.dumps(run_fields(extra=1)), encoding="utf-8")
    with pytest.raises(AccuracyError, match="invalid stored run bad.json"):
        load_run(bad)


def test_a_load_error_does_not_name_a_local_directory(tmp_path: Path) -> None:
    with pytest.raises(AccuracyError) as run_error:
        load_run(tmp_path / "none.json")
    assert str(run_error.value) == "invalid stored run none.json: the file cannot be read"
    with pytest.raises(AccuracyError) as labels_error:
        load_labels(tmp_path / "none.json")
    assert str(labels_error.value) == "invalid usage labels: the file cannot be read"
    for caught in (run_error, labels_error):
        assert str(tmp_path) not in str(caught.value)


# --- Scores ------------------------------------------------------------------------------


def test_usage_is_scored_against_the_labels() -> None:
    run = small_run()
    labels = small_labels()
    assert score_usage(run.arms[0].answers, labels) == UsageScore(
        findings=3, classified=3, exact=3, accepted=3
    )
    # TOKEN_PERMIT is wrong for the first, accepted for the second, and the third matches.
    assert score_usage(run.arms[1].answers, labels) == UsageScore(
        findings=3, classified=3, exact=1, accepted=2
    )


def test_a_failure_scores_nothing() -> None:
    arm = Arm.model_validate(arm_fields(usage=("AUTH_SIGNER_CHECK", None, "OTHER")))
    assert score_usage(arm.answers, small_labels()) == UsageScore(
        findings=3, classified=2, exact=1, accepted=1
    )


def test_scoring_refuses_answers_the_labels_do_not_cover() -> None:
    answers = small_run().arms[0].answers
    with pytest.raises(AccuracyError, match="labels do not cover"):
        score_usage(answers[:2], small_labels())
    stray = Answer.model_validate(answer_fields(file="C.sol"))
    with pytest.raises(AccuracyError, match="labels do not cover"):
        score_usage([*answers[:2], stray], small_labels())


def test_routed_answers_take_each_finding_from_the_model_it_is_routed_to() -> None:
    run = small_run()
    routed = routed_answers(run, Mode.FULL)
    assert [answer.key for answer in routed] == run.keys()
    assert [answer.usage_category for answer in routed] == [
        UsageCategory.AUTH_SIGNER_CHECK,
        UsageCategory.TOKEN_PERMIT,
        UsageCategory.MULTISIG_THRESHOLD,
    ]
    assert [answer.migration_difficulty for answer in routed] == [
        MigrationDifficulty.HIGH,
        MigrationDifficulty.HIGH,
        MigrationDifficulty.LOW,
    ]
    assert all(answer.routed for answer in routed)
    assert score_usage(routed, small_labels()) == UsageScore(3, 3, 2, 3)


def test_routed_answers_need_an_arm_of_the_mode() -> None:
    with pytest.raises(AccuracyError, match="no basic arm"):
        routed_answers(small_run(), Mode.BASIC)


def test_agreement_counts_the_findings_answered_the_same() -> None:
    run = small_run()
    assert agreement(run.arms[0], run.arms[1]) == Agreement(
        findings=3, both_classified=3, same_usage=1, same_difficulty=1
    )
    assert agreement(run.arms[0], run.arms[0]) == Agreement(3, 3, 3, 3)
    assert mode_agreement(run, Mode.FULL) == agreement(run.arms[0], run.arms[1])


def test_agreement_leaves_out_a_finding_either_arm_failed() -> None:
    one = Arm.model_validate(arm_fields(usage=("AUTH_SIGNER_CHECK", None, "OTHER")))
    other = Arm.model_validate(arm_fields(model=BIG, usage=("AUTH_SIGNER_CHECK", "OTHER", None)))
    assert agreement(one, other) == Agreement(
        findings=3, both_classified=1, same_usage=1, same_difficulty=1
    )
    assert agreement(other, one) == agreement(one, other)


def test_agreement_tells_usage_from_difficulty() -> None:
    one = Arm.model_validate(arm_fields(difficulty=("HIGH", "HIGH", "HIGH")))
    other = Arm.model_validate(
        arm_fields(
            model=BIG,
            usage=("OTHER", "OTHER", "OTHER"),
            difficulty=("HIGH", "LOW", "HIGH"),
        )
    )
    assert agreement(one, other) == Agreement(3, 3, same_usage=1, same_difficulty=2)


def test_agreement_refuses_arms_of_other_findings() -> None:
    one = Arm.model_validate(arm_fields())
    other = Arm.model_validate(_other_findings())
    with pytest.raises(AccuracyError, match="do not answer the same findings"):
        agreement(one, other)


@pytest.mark.parametrize("count", [1, 3])
def test_mode_agreement_needs_two_arms(count: int) -> None:
    arms = [
        arm_fields("full", f"model-{number}", routed=(number == 0,) * 3) for number in range(count)
    ]
    with pytest.raises(AccuracyError, match=f"the run has {count}"):
        mode_agreement(small_run(arms=arms), Mode.FULL)


def test_difficulty_counts_name_every_value() -> None:
    arm = Arm.model_validate(arm_fields(usage=("OTHER", None, "OTHER")))
    assert difficulty_counts(arm.answers) == {
        MigrationDifficulty.LOW: 1,
        MigrationDifficulty.MEDIUM: 0,
        MigrationDifficulty.HIGH: 1,
        MigrationDifficulty.UNKNOWN: 0,
    }
    assert list(difficulty_counts([])) == list(MigrationDifficulty)


def test_scores_are_written_as_lines() -> None:
    text = format_scores(small_run(), small_labels(), SMALL_SETTLED)
    lines = text.splitlines()
    assert lines[0] == "run of 2026-12-22: 6 calls, $0.0200"
    assert "  the prompts have changed since this run was made" in lines
    assert (
        f"  full mode, {MINI}: usage 3 of 3 (3 counting accepted), 3 classified; "
        "difficulty LOW 1, MEDIUM 1, HIGH 1, UNKNOWN 0" in lines
    )
    assert (
        f"  full mode, {BIG}: usage 1 of 3 (2 counting accepted), 3 classified; "
        "difficulty LOW 0, MEDIUM 0, HIGH 3, UNKNOWN 0" in lines
    )
    assert (
        "  full mode, as routed: usage 2 of 3 (3 counting accepted), 3 classified; "
        "difficulty LOW 1, MEDIUM 0, HIGH 2, UNKNOWN 0" in lines
    )
    assert (
        "  full mode, the two models: same usage on 1 of 3, same difficulty on 1 of 3, "
        "and on 1 of 2 where the model decides" in lines
    )
    assert not any("basic" in line for line in lines)


def test_scores_give_difficulty_apart_for_the_scanner_and_the_model() -> None:
    lines = format_scores(small_run(), small_labels(), SMALL_SETTLED).splitlines()
    start = 2
    # One line of difficulty under each arm and under the routed answers, in that order.
    assert [line for line in lines[start:] if line.startswith("    difficulty")] == [
        "    difficulty matches the label on 2 of 2 where the model decides (2 counting "
        "accepted), and on 1 of 1 where the scanner settles it",
        "    difficulty matches the label on 1 of 2 where the model decides (1 counting "
        "accepted), and on 0 of 1 where the scanner settles it",
        "    difficulty matches the label on 1 of 2 where the model decides (1 counting "
        "accepted), and on 1 of 1 where the scanner settles it",
    ]
    assert lines[start].startswith(f"  full mode, {MINI}:")
    assert lines[start + 1].startswith("    difficulty")


def test_scores_count_only_the_settled_value_itself_where_the_scanner_settles() -> None:
    """An accepted value is not a match there: the scanner's value is the only right one."""
    settled = {("A.sol", 9, "ecrecover"): MigrationDifficulty.MEDIUM}
    arms = [arm_fields("full", MINI, routed=(True, True, True), difficulty=("HIGH",) * 3)]
    arms[0]["answers"][1]["migration_difficulty"] = "UNKNOWN"
    text = format_scores(small_run(arms=arms), small_labels(), settled)
    # The label of that finding is MEDIUM and accepts UNKNOWN, which the arm answered.
    assert text.count("and on 0 of 1 where the scanner settles it") == 2
    assert "on 1 of 2 where the model decides (1 counting accepted)" in text


def test_scores_with_nothing_settled_count_every_finding_as_the_model_s() -> None:
    text = format_scores(small_run(), small_labels(), {})
    assert "on 3 of 3 where the model decides (3 counting accepted), and on 0 of 0" in text
    assert "same difficulty on 1 of 3, and on 1 of 3 where the model decides" in text


# --- Difficulty --------------------------------------------------------------------------


def test_difficulty_is_scored_against_the_labels() -> None:
    run = small_run()
    labels = small_labels()
    assert score_difficulty(run.arms[0].answers, labels) == DifficultyScore(
        findings=3, classified=3, exact=3, accepted=3
    )
    # HIGH is the label of the first, not accepted for the second, and wrong for the third.
    assert score_difficulty(run.arms[1].answers, labels) == DifficultyScore(
        findings=3, classified=3, exact=1, accepted=1
    )


def test_an_accepted_difficulty_counts_only_as_accepted() -> None:
    arm = Arm.model_validate(arm_fields(difficulty=("UNKNOWN", "UNKNOWN", "UNKNOWN")))
    assert score_difficulty(arm.answers, small_labels()) == DifficultyScore(
        findings=3, classified=3, exact=0, accepted=1
    )


def test_difficulty_is_scored_over_the_findings_asked_for() -> None:
    run = small_run()
    labels = small_labels()
    by_scanner = set(SMALL_SETTLED)
    assert score_difficulty(run.arms[1].answers, labels, only=SMALL_BY_MODEL) == DifficultyScore(
        findings=2, classified=2, exact=1, accepted=1
    )
    assert score_difficulty(run.arms[1].answers, labels, only=by_scanner) == DifficultyScore(
        findings=1, classified=1, exact=0, accepted=0
    )
    assert score_difficulty(run.arms[0].answers, labels, only=by_scanner) == DifficultyScore(
        findings=1, classified=1, exact=1, accepted=1
    )
    assert score_difficulty(run.arms[0].answers, labels, only=set()) == DifficultyScore(0, 0, 0, 0)


def test_a_failure_scores_no_difficulty() -> None:
    arm = Arm.model_validate(arm_fields(usage=("AUTH_SIGNER_CHECK", None, "OTHER")))
    assert score_difficulty(arm.answers, small_labels()) == DifficultyScore(
        findings=3, classified=2, exact=2, accepted=2
    )
    assert score_difficulty(arm.answers, small_labels(), only=SMALL_BY_MODEL) == DifficultyScore(
        findings=2, classified=1, exact=1, accepted=1
    )


def test_difficulty_scoring_refuses_answers_the_labels_do_not_cover() -> None:
    answers = small_run().arms[0].answers
    with pytest.raises(AccuracyError, match="labels do not cover"):
        score_difficulty(answers[:2], small_labels())
    with pytest.raises(AccuracyError, match="labels do not cover"):
        score_difficulty(answers[:2], small_labels(), only=SMALL_BY_MODEL)


def test_agreement_is_counted_over_the_findings_asked_for() -> None:
    run = small_run()
    one, other = run.arms
    assert agreement(one, other, only=SMALL_BY_MODEL) == Agreement(
        findings=2, both_classified=2, same_usage=0, same_difficulty=1
    )
    assert agreement(one, other, only=set(SMALL_SETTLED)) == Agreement(
        findings=1, both_classified=1, same_usage=1, same_difficulty=0
    )
    assert agreement(one, other, only=set()) == Agreement(0, 0, 0, 0)
    assert mode_agreement(run, Mode.FULL, only=SMALL_BY_MODEL) == agreement(
        one, other, only=SMALL_BY_MODEL
    )
    failed = Arm.model_validate(arm_fields(model=BIG, usage=(None, "OTHER", "OTHER")))
    assert agreement(one, failed, only=SMALL_BY_MODEL) == Agreement(
        findings=2, both_classified=1, same_usage=1, same_difficulty=1
    )


def test_labels_must_be_the_settled_value_where_the_scanner_settles() -> None:
    labels = small_labels()
    check_labels_fit_scanner(labels, SMALL_SETTLED)
    check_labels_fit_scanner(labels, {})
    # A settled finding the labels do not name is for the cover check to report.
    check_labels_fit_scanner(labels, {("C.sol", 1, "ecrecover"): MigrationDifficulty.LOW})
    with pytest.raises(AccuracyError, match=r"B\.sol line 3: the scanner settles HIGH"):
        check_labels_fit_scanner(labels, {("B.sol", 3, "ecrecover"): MigrationDifficulty.HIGH})
    # The second label is MEDIUM and also accepts UNKNOWN: neither form fits a settled value.
    with pytest.raises(AccuracyError, match=r"A\.sol line 9: the scanner settles UNKNOWN"):
        check_labels_fit_scanner(labels, {("A.sol", 9, "ecrecover"): MigrationDifficulty.UNKNOWN})
    with pytest.raises(AccuracyError, match=r"A\.sol line 9: the scanner settles MEDIUM"):
        check_labels_fit_scanner(labels, {("A.sol", 9, "ecrecover"): MigrationDifficulty.MEDIUM})


def test_the_scanner_settles_seven_of_the_golden_findings(labels: UsageLabels) -> None:
    files = golden_files()
    settled = settled_by_scanner(files)
    assert Counter(settled.values()) == {
        MigrationDifficulty.LOW: 4,
        MigrationDifficulty.HIGH: 2,
        MigrationDifficulty.UNKNOWN: 1,
    }
    assert set(settled) < set(golden_keys(files))
    check_labels_fit_scanner(labels, settled)
    by_key = labels.by_key()
    for key, difficulty in settled.items():
        assert by_key[key].migration_difficulty is difficulty
        assert by_key[key].difficulty_also_accepted == []
        assert by_key[key].difficulty_reason.startswith("Settled by the scanner: ")
    for key, label in by_key.items():
        if key not in settled:
            assert "Settled by the scanner" not in label.difficulty_reason


def test_settled_by_scanner_is_empty_for_no_files() -> None:
    assert settled_by_scanner([]) == {}
    assert settled_by_scanner([], by_kind=True) == {}


def test_the_kind_of_line_settles_the_other_thirteen_as_their_labels_say(
    labels: UsageLabels,
) -> None:
    """The rule was written after the labels. It gives the first value of every one."""
    files = golden_files()
    by_signer = settled_by_scanner(files)
    settled = settled_by_scanner(files, by_kind=True)
    assert set(settled) == set(golden_keys(files))
    assert {key: settled[key] for key in by_signer} == by_signer
    by_kind = {key: value for key, value in settled.items() if key not in by_signer}
    assert Counter(by_kind.values()) == {
        MigrationDifficulty.MEDIUM: 7,
        MigrationDifficulty.HIGH: 5,
        MigrationDifficulty.UNKNOWN: 1,
    }
    by_key = labels.by_key()
    for key, difficulty in by_kind.items():
        assert by_key[key].migration_difficulty is difficulty
    # The labels of these thirteen are left as they were written, with the other values
    # they accept: the stored runs are scored against them.
    assert sum(bool(by_key[key].difficulty_also_accepted) for key in by_kind) == 9


@pytest.mark.parametrize(
    ("run_on", "by_kind"),
    [
        ("2026-12-22", False),
        ("2026-12-26", False),
        ("2026-12-27", True),
        ("2026-12-28", True),
        ("2027-01-01", True),
    ],
)
def test_a_run_is_split_by_the_rule_of_the_day_it_was_made(run_on: str, by_kind: bool) -> None:
    assert SETTLED_BY_KIND_FROM == "2026-12-27"
    assert made_by_kind(run_on) is by_kind
    files = golden_files()
    assert settled_for_run(run_on, files) == settled_by_scanner(files, by_kind=by_kind)
    assert len(settled_for_run(run_on, files)) == (20 if by_kind else 7)


@pytest.mark.parametrize("run_on", ["", "27 December 2026", "2026-13-01", "2026-12-27 ", "9999"])
def test_a_day_that_is_no_date_is_refused(run_on: str) -> None:
    with pytest.raises(ValueError):
        made_by_kind(run_on)
    with pytest.raises(ValueError):
        settled_for_run(run_on, [])


def test_every_stored_run_is_split_by_the_signer_answer_alone(runs: dict[str, AccuracyRun]) -> None:
    for run in runs.values():
        assert not made_by_kind(run.run_on)


def test_scores_say_nothing_of_the_prompts_when_they_have_not_changed() -> None:
    text = format_scores(small_run(prompts_sha256=prompts_digest()), small_labels(), SMALL_SETTLED)
    assert "prompts have changed" not in text


def test_scores_of_one_arm_have_no_agreement_line() -> None:
    arms = [arm_fields("basic", MINI, routed=(True, True, True))]
    text = format_scores(small_run(arms=arms), small_labels(), SMALL_SETTLED)
    assert "basic mode, as routed: usage 3 of 3" in text
    assert "the two models" not in text


def test_scores_of_three_arms_have_no_agreement_line() -> None:
    arms = [arm_fields("full", f"model-{number}", routed=(number == 0,) * 3) for number in range(3)]
    text = format_scores(small_run(arms=arms), small_labels(), SMALL_SETTLED)
    assert text.count("full mode, model-") == 3
    assert "full mode, as routed: usage 3 of 3" in text
    assert "the two models" not in text


def test_prompts_digest_follows_the_wording_of_both_prompts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = prompts_digest()
    assert len(before) == 64 and set(before) <= set("0123456789abcdef")
    assert prompts_digest() == before
    monkeypatch.setattr(accuracy, "describe_classification_task", lambda: "another task")
    changed_task = prompts_digest()
    assert changed_task != before
    monkeypatch.undo()
    monkeypatch.setattr(accuracy, "build_classification_prompt", lambda sink: "another prompt")
    assert prompts_digest() not in {before, changed_task}


# --- Making a run, mocked ----------------------------------------------------------------


@pytest.fixture(scope="module")
def mocked() -> tuple[AccuracyRun, MockTransport]:
    transport = MockTransport()
    run = run_accuracy(transport, today="2026-12-22")
    return run, transport


def test_a_mocked_run_has_four_arms_of_twenty_answers(
    mocked: tuple[AccuracyRun, MockTransport],
) -> None:
    run, transport = mocked
    assert [(arm.mode, arm.model) for arm in run.arms] == [
        (Mode.BASIC, MINI),
        (Mode.BASIC, BIG),
        (Mode.FULL, MINI),
        (Mode.FULL, BIG),
    ]
    keys = golden_keys(golden_files())
    for arm in run.arms:
        assert arm.keys() == keys
        assert all(answer.classified for answer in arm.answers)
        assert arm.calls == 20
    assert run.run_on == "2026-12-22"
    assert run.prompts_sha256 == prompts_digest()
    assert transport.prompts is not None and len(transport.prompts) == 80
    assert run.calls == 80


def test_each_arm_asks_only_its_own_model(mocked: tuple[AccuracyRun, MockTransport]) -> None:
    _, transport = mocked
    assert transport.prompts is not None
    models = [model for model, _ in transport.prompts]
    assert models == [MINI] * 20 + [BIG] * 20 + [MINI] * 20 + [BIG] * 20


def test_a_mocked_run_sends_no_local_directory(mocked: tuple[AccuracyRun, MockTransport]) -> None:
    _, transport = mocked
    assert transport.prompts is not None
    for _, prompt in transport.prompts:
        assert str(REPO_ROOT) not in prompt
        assert str(Path.home()) not in prompt
        assert "file_path: evals/golden_dataset/" in prompt


def test_routed_marks_the_model_the_router_chooses(
    mocked: tuple[AccuracyRun, MockTransport],
) -> None:
    run, _ = mocked
    chosen = {
        sink_key(sink): select_model(str(sink["matched_pattern"]), str(sink["context_window"]))
        for file in golden_files()
        for sink in file.sinks
    }
    assert Counter(chosen.values()) == {MINI: 10, BIG: 10}
    for arm in run.arms:
        for answer in arm.answers:
            assert answer.routed is (chosen[answer.key] == arm.model)


def test_a_mocked_run_records_cost_from_the_reported_tokens(
    mocked: tuple[AccuracyRun, MockTransport],
) -> None:
    run, transport = mocked
    assert transport.prompts is not None
    for arm, start in zip(run.arms, range(0, 80, 20), strict=True):
        prompts = [prompt for _, prompt in transport.prompts[start : start + 20]]
        assert arm.prompt_tokens == sum(len(prompt) // 4 for prompt in prompts)
        assert arm.completion_tokens == 20 * 40
        expected = PRICES[arm.model].cost(arm.prompt_tokens, arm.completion_tokens)
        assert arm.cost_usd == pytest.approx(expected, abs=1e-6)
    assert run.cost_usd == pytest.approx(sum(arm.cost_usd for arm in run.arms))


def test_a_mocked_run_scores_as_its_fixed_answer(
    mocked: tuple[AccuracyRun, MockTransport], labels: UsageLabels
) -> None:
    run, _ = mocked
    settled = settled_by_scanner(golden_files(), by_kind=True)
    assert len(settled) == 20
    for arm in run.arms:
        assert score_usage(arm.answers, labels) == UsageScore(20, 20, exact=10, accepted=12)
        # The mock says HIGH for everything. The scanner's value stands where it settles,
        # which is now every golden finding: the seven MEDIUM are none of the mock's.
        assert difficulty_counts(arm.answers) == {
            MigrationDifficulty.LOW: 4,
            MigrationDifficulty.MEDIUM: 7,
            MigrationDifficulty.HIGH: 7,
            MigrationDifficulty.UNKNOWN: 2,
        }
        for answer in arm.answers:
            assert answer.migration_difficulty is settled[answer.key]
        assert score_difficulty(arm.answers, labels, only=set(settled)) == DifficultyScore(
            20, 20, 20, 20
        )
    for mode in Mode:
        assert mode_agreement(run, mode) == Agreement(20, 20, 20, 20)
        assert score_usage(routed_answers(run, mode), labels).exact == 10


def test_a_run_may_be_of_one_mode() -> None:
    transport = MockTransport()
    run = run_accuracy(transport, modes=[Mode.FULL], today="2026-12-22")
    assert [(arm.mode, arm.model) for arm in run.arms] == [(Mode.FULL, MINI), (Mode.FULL, BIG)]
    assert transport.prompts is not None and len(transport.prompts) == 40


def test_a_run_restores_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    run = run_accuracy(MockTransport(), modes=[Mode.FULL], today="2026-12-22")
    assert Path.cwd().resolve() == tmp_path.resolve()
    assert all(answer.classified for arm in run.arms for answer in arm.answers)


def test_a_run_uses_the_router_it_is_given() -> None:
    router = ModelRouterConfig(fast_model=BIG, reasoning_model=MINI)
    run = run_accuracy(MockTransport(), modes=[Mode.BASIC], router=router, today="2026-12-22")
    assert [arm.model for arm in run.arms] == [BIG, MINI]
    swapped = {answer.key: answer.routed for answer in run.arms[0].answers}
    plain = run_accuracy(MockTransport(), modes=[Mode.BASIC], today="2026-12-22")
    usual = {answer.key: answer.routed for answer in plain.arms[1].answers}
    assert swapped == {key: not routed for key, routed in usual.items()}


def test_a_router_with_one_model_is_refused() -> None:
    router = ModelRouterConfig(fast_model=MINI, reasoning_model=MINI)
    transport = MockTransport()
    with pytest.raises(AccuracyError, match="two different models"):
        run_accuracy(transport, router=router)
    assert transport.prompts is None


def test_an_unpriced_model_is_refused_before_any_call() -> None:
    router = ModelRouterConfig(fast_model=MINI, reasoning_model="a-model-with-no-price")
    transport = MockTransport()
    with pytest.raises(UnpricedModelError):
        run_accuracy(transport, router=router)
    assert transport.prompts is None


def test_an_empty_dataset_is_refused(tmp_path: Path) -> None:
    transport = MockTransport()
    with pytest.raises(AccuracyError, match="no finding to classify"):
        run_accuracy(transport, dataset_dir=tmp_path)
    (tmp_path / "Plain.sol").write_text("contract Plain {}\n", encoding="utf-8")
    with pytest.raises(AccuracyError, match="no finding to classify"):
        run_accuracy(transport, dataset_dir=tmp_path)
    assert transport.prompts is None


@pytest.mark.parametrize("budget", [0, -1, MAX_BUDGET_USD + 0.01, float("nan"), True])
def test_a_bad_budget_is_refused(budget: float) -> None:
    transport = MockTransport()
    with pytest.raises(ValueError, match="budget"):
        run_accuracy(transport, budget_usd=budget)
    assert transport.prompts is None


def test_a_reached_budget_stops_the_run() -> None:
    transport = MockTransport()
    with pytest.raises(BudgetExceededError):
        run_accuracy(transport, budget_usd=0.001)
    assert transport.prompts is not None
    assert 0 < len(transport.prompts) < 80


def test_a_budget_too_small_for_one_call_makes_none() -> None:
    transport = MockTransport()
    with pytest.raises(BudgetExceededError):
        run_accuracy(transport, budget_usd=0.000001)
    assert transport.prompts is None


def _fixture_copy(tmp_path: Path, name: str, old: str, new: str) -> Path:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    source = (REPO_ROOT / "evals" / "golden_dataset" / name).read_text(encoding="utf-8")
    assert old in source
    (dataset / name).write_text(source.replace(old, new, 1), encoding="utf-8")
    return dataset


def test_a_prompt_that_names_a_local_directory_stops_the_run(tmp_path: Path) -> None:
    dataset = _fixture_copy(
        tmp_path, "ECDSA.sol", "ecrecover(", f"/* {Path.home()}/x */ ecrecover("
    )
    transport = MockTransport()
    with pytest.raises(LocalPathError):
        run_accuracy(transport, dataset_dir=dataset)
    assert transport.prompts is None


def test_a_dataset_outside_the_repository_is_asked_about_by_file_name(tmp_path: Path) -> None:
    dataset = _fixture_copy(tmp_path, "ECDSA.sol", "ecrecover(", "ecrecover(")
    transport = MockTransport()
    run = run_accuracy(transport, dataset_dir=dataset, today="2026-12-22")
    assert run.keys() == [("ECDSA.sol", 148, "ecrecover")]
    assert transport.prompts is not None
    assert all("file_path: ECDSA.sol\n" in prompt for _, prompt in transport.prompts)
    assert all(str(tmp_path) not in prompt for _, prompt in transport.prompts)


class _Scripted:
    """A transport that answers from a list, then repeats its last answer."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.prompts: list[str] = []

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        self.prompts.append(prompt)
        text = self.answers[min(len(self.prompts), len(self.answers)) - 1]
        return Completion(text=text, prompt_tokens=10, completion_tokens=10)


VALID = (
    '{"usage_category": "TOKEN_PERMIT", "migration_difficulty": "LOW", '
    '"rationale": "r", "migration_guidance": "g"}'
)


def test_an_answer_that_never_fits_the_schema_is_recorded_as_a_failure(tmp_path: Path) -> None:
    dataset = _fixture_copy(tmp_path, "ECDSA.sol", "ecrecover(", "ecrecover(")
    transport = _Scripted('{"usage_category": "NOT_A_CATEGORY"}')
    run = run_accuracy(transport, dataset_dir=dataset, modes=[Mode.BASIC], today="2026-12-22")
    for arm in run.arms:
        (answer,) = arm.answers
        assert not answer.classified
        assert answer.failure.startswith("CitationGuardrailError") or answer.failure.startswith(
            "ClassificationError"
        )
        assert arm.calls > 1
    assert score_usage(
        run.arms[0].answers,
        UsageLabels.model_validate(
            labels_fields(labels=[label_fields(file="ECDSA.sol", line_number=148)])
        ),
    ) == UsageScore(findings=1, classified=0, exact=0, accepted=0)


def test_a_failure_does_not_stop_the_arm() -> None:
    """The first finding never gets a valid answer; the other nineteen do."""

    class FirstFails(_Scripted):
        def complete_with_usage(
            self, prompt: str, *, model: str, max_output_tokens: int | None = None
        ) -> Completion:
            self.prompts.append(prompt)
            bad = "BLS12Verifier.sol\nline_number: 6\n" in prompt
            return Completion(
                text="not json" if bad else VALID, prompt_tokens=1, completion_tokens=1
            )

    files = golden_files()
    transport = FirstFails()
    from llm.corpus_classifier import PathGuardTransport
    from llm.metered import MeteredClient

    client = MeteredClient(PathGuardTransport(transport), budget_usd=1.0)
    answers = run_arm(Mode.BASIC, MINI, client, files)
    assert [answer.classified for answer in answers] == [False] + [True] * 19
    assert answers[0].failure
    assert answers[1].usage_category is UsageCategory.TOKEN_PERMIT
    # The answer says LOW. The line is a pairing precompile, which the scanner settles.
    assert '"migration_difficulty": "LOW"' in VALID
    assert answers[1].migration_difficulty is MigrationDifficulty.HIGH


def test_full_mode_reads_the_file_when_the_model_asks_for_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tool reads the fixture by its prompt path, whatever the working directory."""
    monkeypatch.chdir(tmp_path)
    transport = _Scripted('{"tool": "enclosing_function", "arguments": {}}', VALID)
    files = [file for file in golden_files() if file.source_path.name == "ERC20Permit.sol"]
    from llm.corpus_classifier import PathGuardTransport
    from llm.metered import MeteredClient

    client = MeteredClient(PathGuardTransport(transport), budget_usd=1.0)
    (answer,) = run_arm(Mode.FULL, MINI, client, files)
    assert answer.classified
    assert answer.usage_category is UsageCategory.TOKEN_PERMIT
    assert len(transport.prompts) == 2
    assert "tool_results:\nenclosing_function: " in transport.prompts[1]
    assert "function permit(address owner" in transport.prompts[1]
    assert Path.cwd().resolve() == tmp_path.resolve()


def test_full_mode_reads_a_fixture_outside_the_repository(tmp_path: Path) -> None:
    dataset = _fixture_copy(
        tmp_path, "ERC20Permit.sol", "return ECDSA.recover", "return  ECDSA.recover"
    )
    transport = _Scripted('{"tool": "enclosing_function", "arguments": {}}', VALID)
    run = run_accuracy(transport, dataset_dir=dataset, modes=[Mode.FULL], today="2026-12-22")
    assert all(answer.classified for arm in run.arms for answer in arm.answers)
    assert "function permit(address owner" in transport.prompts[1]


def test_model_text_is_stored_as_one_plain_line(tmp_path: Path) -> None:
    dataset = _fixture_copy(tmp_path, "ECDSA.sol", "ecrecover(", "ecrecover(")
    hostile = json.dumps(
        {
            "usage_category": "AUTH_SIGNER_CHECK",
            "migration_difficulty": "HIGH",
            "rationale": "line one\nline two\u202e <script>alert(1)</script>",
            "migration_guidance": "word " * 2_000,
        }
    )
    run = run_accuracy(
        _Scripted(hostile), dataset_dir=dataset, modes=[Mode.BASIC], today="2026-12-22"
    )
    (answer,) = run.arms[0].answers
    assert answer.rationale == "line one line two <script>alert(1)</script>"
    assert len(answer.migration_guidance) <= MAX_TEXT_CHARS
    assert answer.migration_guidance == answer.migration_guidance.strip()
    assert "\n" not in answer.migration_guidance
    assert AccuracyRun.model_validate_json(render_run(run)) == run


def test_one_call_each_is_a_ceiling_on_one_call_for_each_finding() -> None:
    files = golden_files()
    whole = one_call_each_usd(files)
    assert whole == pytest.approx(2 * one_call_each_usd(files, modes=[Mode.FULL]))
    assert whole > 0
    assert one_call_each_usd(files, max_output_tokens=800) > whole
    assert one_call_each_usd([]) == 0
    with pytest.raises(UnpricedModelError):
        one_call_each_usd(files, router=ModelRouterConfig(reasoning_model="no-price"))


def test_one_call_each_is_above_what_a_mocked_run_costs(
    mocked: tuple[AccuracyRun, MockTransport],
) -> None:
    run, _ = mocked
    assert one_call_each_usd(golden_files()) > run.cost_usd


# --- The command -------------------------------------------------------------------------


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: object, *args: object, **kwargs: object) -> Completion:
        raise AssertionError("the network client must not be reached")

    monkeypatch.setattr(OpenAICompatibleClient, "complete_with_usage", refuse)


def test_command_prints_the_stored_runs(
    no_network: None,
    capsys: pytest.CaptureFixture[str],
    first_run: AccuracyRun,
    labels: UsageLabels,
) -> None:
    assert main([]) == 0
    output = capsys.readouterr().out
    settled = settled_by_scanner(golden_files())
    assert [name for name, _ in STORED_RUNS] == ["first run", "second run", "third run"]
    expected = []
    for name, path in STORED_RUNS:
        expected.append(f"{name} (evals/classification/{path.name})")
        expected.append(format_scores(load_run(path), labels, settled))
    assert output == "\n".join(expected) + "\n"
    assert format_scores(first_run, labels, settled) in output


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--output", "x.json"], "pass --live as well"),
        (["--live"], "needs --output"),
    ],
)
def test_command_refuses_half_a_request(
    no_network: None,
    arguments: list[str],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(arguments, env=LIVE_ENV) == 2
    assert message in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_command_keeps_a_stored_run(
    no_network: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "run.json"
    output.write_text("kept", encoding="utf-8")
    assert main(["--live", "--output", str(output)], env=LIVE_ENV, transport=MockTransport()) == 2
    assert "kept as it was written" in capsys.readouterr().err
    assert output.read_text(encoding="utf-8") == "kept"


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"LLM_API_KEY": "sk-test"}, "PQC_LIVE_LLM_EVAL=1"),
        ({"PQC_LIVE_LLM_EVAL": "0", "LLM_API_KEY": "sk-test"}, "PQC_LIVE_LLM_EVAL=1"),
        ({"PQC_LIVE_LLM_EVAL": "1"}, "missing API key"),
        ({"PQC_LIVE_LLM_EVAL": "1", "LLM_API_KEY": "your_key_here"}, "missing API key"),
    ],
)
def test_command_needs_both_switches(
    no_network: None,
    env: dict[str, str],
    message: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "run.json"
    transport = MockTransport()
    assert main(["--live", "--output", str(output)], env=env, transport=transport) == 2
    assert message in capsys.readouterr().err
    assert not output.exists()
    assert transport.prompts is None


def test_command_writes_a_run(
    no_network: None, tmp_path: Path, capsys: pytest.CaptureFixture[str], labels: UsageLabels
) -> None:
    output = tmp_path / "deep" / "run.json"
    transport = MockTransport()
    code = main(
        ["--live", "--output", str(output), "--budget-usd", "1"],
        env=LIVE_ENV,
        transport=transport,
        today="2026-12-23",
    )
    assert code == 0
    run = load_run(output)
    assert run.run_on == "2026-12-23"
    assert len(run.arms) == 4
    printed = capsys.readouterr().out
    assert "20 findings, 4 arms; one call for each costs at most $" in printed
    assert "enforced budget $1.00" in printed
    assert format_scores(run, labels, settled_by_scanner(golden_files())) in printed
    assert "Wrote run.json" in printed
    assert str(tmp_path) not in output.read_text(encoding="utf-8")


def test_a_run_made_now_is_scored_with_every_difficulty_settled(
    no_network: None, tmp_path: Path, capsys: pytest.CaptureFixture[str], labels: UsageLabels
) -> None:
    """A model decides no golden difficulty now, and the scores of a new run say so."""
    output = tmp_path / "run.json"
    code = main(
        ["--live", "--output", str(output), "--budget-usd", "1"],
        env=LIVE_ENV,
        transport=MockTransport(),
        today=SETTLED_BY_KIND_FROM,
    )
    assert code == 0
    run = load_run(output)
    printed = capsys.readouterr().out
    assert format_scores(run, labels, settled_by_scanner(golden_files(), by_kind=True)) in printed
    assert format_scores(run, labels, settled_by_scanner(golden_files())) not in printed
    assert printed.count("on 0 of 0 where the model decides (0 counting accepted)") == 6
    assert printed.count("and on 20 of 20 where the scanner settles it") == 6


@pytest.mark.parametrize("budget", ["0", "-1", "5.01", "nan"])
def test_command_refuses_a_bad_budget(
    no_network: None, budget: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "run.json"
    transport = MockTransport()
    arguments = ["--live", "--output", str(output), "--budget-usd", budget]
    assert main(arguments, env=LIVE_ENV, transport=transport) == 2
    captured = capsys.readouterr()
    assert "budget" in captured.err
    assert captured.out == ""
    assert not output.exists()
    assert transport.prompts is None


def test_command_writes_nothing_when_the_budget_is_reached(
    no_network: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "run.json"
    arguments = ["--live", "--output", str(output), "--budget-usd", "0.001"]
    assert main(arguments, env=LIVE_ENV, transport=MockTransport()) == 1
    assert "Stopped, and nothing was written" in capsys.readouterr().err
    assert not output.exists()


def test_command_reports_labels_that_do_not_cover_the_findings(
    no_network: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "labels.json"
    path.write_text(json.dumps(labels_fields()), encoding="utf-8")
    monkeypatch.setattr(accuracy, "LABELS_PATH", path)
    monkeypatch.setattr(accuracy.load_labels, "__defaults__", (path,))
    assert main([]) == 2
    assert "labels do not cover the findings" in capsys.readouterr().err


def test_command_makes_no_call_when_the_labels_do_not_cover_the_findings(
    no_network: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "labels.json"
    path.write_text(json.dumps(labels_fields()), encoding="utf-8")
    monkeypatch.setattr(accuracy.load_labels, "__defaults__", (path,))
    output = tmp_path / "run.json"
    transport = MockTransport()
    assert main(["--live", "--output", str(output)], env=LIVE_ENV, transport=transport) == 2
    assert "labels do not cover the findings" in capsys.readouterr().err
    assert transport.prompts is None
    assert not output.exists()


def _golden_labels_with(tmp_path: Path, file: str, line: int, **changes: Any) -> Path:
    stored = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    (label,) = [
        entry
        for entry in stored["labels"]
        if entry["file"] == file and entry["line_number"] == line
    ]
    label.update(changes)
    path = tmp_path / "labels.json"
    path.write_text(json.dumps(stored), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "changes",
    [
        {"migration_difficulty": "HIGH"},
        {"difficulty_also_accepted": ["MEDIUM"]},
    ],
)
def test_command_refuses_a_label_that_differs_from_what_the_scanner_settles(
    no_network: None,
    changes: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _golden_labels_with(tmp_path, "Safe.sol", 329, **changes)
    monkeypatch.setattr(accuracy.load_labels, "__defaults__", (path,))
    assert main([]) == 2
    captured = capsys.readouterr()
    assert "Safe.sol line 329: the scanner settles LOW" in captured.err
    assert captured.out == ""
    output = tmp_path / "run.json"
    transport = MockTransport()
    assert main(["--live", "--output", str(output)], env=LIVE_ENV, transport=transport) == 2
    assert transport.prompts is None
    assert not output.exists()


def test_command_takes_any_difficulty_label_where_the_model_decides(
    no_network: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _golden_labels_with(tmp_path, "RSA.sol", 20, migration_difficulty="LOW")
    monkeypatch.setattr(accuracy.load_labels, "__defaults__", (path,))
    assert main([]) == 0
    assert "third run" in capsys.readouterr().out


def test_command_reports_a_missing_stored_run(
    no_network: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(accuracy, "STORED_RUNS", (("lost run", tmp_path / "lost.json"),))
    assert main([]) == 2
    assert "invalid stored run lost.json" in capsys.readouterr().err


def test_no_workflow_makes_a_live_accuracy_run() -> None:
    for workflow in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        assert "classification_accuracy.py --live" not in text
        assert "PQC_LIVE_LLM_EVAL" not in text


def test_the_harness_changes_nothing_under_src() -> None:
    """The measurement reads the classifiers; it holds no classifier of its own."""
    text = (REPO_ROOT / "evals" / "classification_accuracy.py").read_text(encoding="utf-8")
    assert "classify_sink_for_full_mode" in text
    assert "classify_sink_with_guardrails" in text
    assert "urllib" not in text and "import openai" not in text


# --- The stored runs ---------------------------------------------------------------------

RUN_SHA256 = {
    "first run": FIRST_RUN_SHA256,
    "second run": "da830137ce2a816b59c2ddb55fefbb7b68074bf8aa6134b1ae37af6ae48c8822",
    "third run": "6d753e59968495ff605ec1019435d63d62d6645d4bb2a3cd078ad36c3be68d1b",
}
RUN_HEADINGS = {
    "first run": "## The first run",
    "second run": "## The second run: a change that was tried and dropped",
    "third run": "## The third run: what the code does now",
}
RUN_NAMES = list(RUN_SHA256)
RULE_BY_KIND_HEADING = "## A second rule: the kind of line where no signer is checked"
P256_AND_RSA = {"P256.sol", "RSA.sol"}


def section(notes: str, heading: str) -> str:
    """Return the part of the notes under one second-level heading."""
    start = notes.index(f"\n{heading}\n")
    end = notes.find("\n## ", start + 1)
    return notes[start:] if end == -1 else notes[start:end]


@pytest.fixture(scope="module")
def runs() -> dict[str, AccuracyRun]:
    return {name: load_run(path) for name, path in STORED_RUNS}


@pytest.fixture(scope="module")
def settled() -> dict[FindingKey, MigrationDifficulty]:
    return settled_by_scanner(golden_files())


@pytest.fixture(scope="module")
def by_model(settled: dict[FindingKey, MigrationDifficulty]) -> set[FindingKey]:
    return set(golden_keys(golden_files())) - set(settled)


def test_the_stored_runs_are_the_three_files() -> None:
    assert dict(STORED_RUNS) == {
        "first run": FIRST_RUN_PATH,
        "second run": SECOND_RUN_PATH,
        "third run": THIRD_RUN_PATH,
    }
    assert [path.name for _, path in STORED_RUNS] == [
        "first_run.json",
        "second_run.json",
        "third_run.json",
    ]
    assert [name for name, _ in STORED_RUNS] == RUN_NAMES == list(RUN_HEADINGS)


def test_section_cuts_at_the_next_heading() -> None:
    notes = "# T\n\n## One\na\n### Sub\nb\n\n## Two\nc\n"
    assert section(notes, "## One") == "\n## One\na\n### Sub\nb\n"
    assert section(notes, "## Two") == "\n## Two\nc\n"
    with pytest.raises(ValueError):
        section(notes, "## Three")


@pytest.mark.parametrize("name", RUN_NAMES)
def test_a_stored_run_is_kept_as_it_was_written(name: str, runs: dict[str, AccuracyRun]) -> None:
    data = dict(STORED_RUNS)[name].read_bytes()
    assert hashlib.sha256(data).hexdigest() == RUN_SHA256[name]
    assert data.decode("utf-8") == render_run(runs[name])


@pytest.mark.parametrize("name", RUN_NAMES)
def test_a_stored_run_holds_no_local_directory_and_no_source(name: str) -> None:
    text = dict(STORED_RUNS)[name].read_text(encoding="utf-8")
    assert str(Path.home()) not in text
    assert "/Users/" not in text and "/home/" not in text
    assert "context_window" not in text and "sink_line" not in text
    stored = json.loads(text)
    assert set(stored) == {"run_on", "prompts_sha256", "arms"}


@pytest.mark.parametrize("name", RUN_NAMES)
def test_a_stored_run_has_the_four_arms(
    name: str, runs: dict[str, AccuracyRun], labels: UsageLabels, notes: str
) -> None:
    run = runs[name]
    assert run.run_on == "2026-12-22"
    assert [(arm.mode, arm.model) for arm in run.arms] == [
        (Mode.BASIC, MINI),
        (Mode.BASIC, BIG),
        (Mode.FULL, MINI),
        (Mode.FULL, BIG),
    ]
    assert run.keys() == golden_keys(golden_files())
    check_labels_cover(labels, run.keys())
    for arm in run.arms:
        assert all(answer.classified for answer in arm.answers)
    assert "on 22 December 2026" in section(notes, RUN_HEADINGS[name])


@pytest.mark.parametrize("name", RUN_NAMES)
def test_a_stored_run_is_routed_as_the_router_routes(
    name: str, runs: dict[str, AccuracyRun]
) -> None:
    chosen = {
        sink_key(sink): select_model(str(sink["matched_pattern"]), str(sink["context_window"]))
        for file in golden_files()
        for sink in file.sinks
    }
    for arm in runs[name].arms:
        for answer in arm.answers:
            assert answer.routed is (chosen[answer.key] == arm.model)


@pytest.mark.parametrize(
    ("name", "calls", "cost"),
    [("first run", 98, "0.1112"), ("second run", 95, "0.1254"), ("third run", 97, "0.1087")],
)
def test_a_stored_run_cost_is_the_price_of_its_tokens(
    name: str, calls: int, cost: str, runs: dict[str, AccuracyRun], notes: str
) -> None:
    run = runs[name]
    for arm in run.arms:
        expected = PRICES[arm.model].cost(arm.prompt_tokens, arm.completion_tokens)
        assert arm.cost_usd == pytest.approx(expected, abs=1e-6)
        assert arm.calls >= len(arm.answers)
    assert run.calls == calls
    assert f"{run.cost_usd:.4f}" == cost
    assert f" {calls} calls, ${cost}" in section(notes, RUN_HEADINGS[name])


def test_the_first_and_third_runs_use_the_prompts_as_they_are(
    runs: dict[str, AccuracyRun], notes: str
) -> None:
    now = prompts_digest()
    assert runs["first run"].prompts_sha256 == now
    assert runs["third run"].prompts_sha256 == now
    assert runs["second run"].prompts_sha256 != now
    assert "by the token counts the endpoint reported" in section(notes, RUN_HEADINGS["first run"])
    assert "The prompts are the ones the first run used" in notes
    assert "with the same prompts as the first run and the settling rule" in notes


def _arm_row(arm: Arm, labels: UsageLabels) -> str:
    score = score_usage(arm.answers, labels)
    return (
        f"| {arm.mode.value} | `{arm.model}` | {score.exact} of {score.findings} | "
        f"{score.accepted} of {score.findings} | {arm.calls} | ${arm.cost_usd:.4f} |"
    )


@pytest.mark.parametrize("name", RUN_NAMES)
def test_notes_usage_table_is_the_run(
    name: str, runs: dict[str, AccuracyRun], labels: UsageLabels, notes: str
) -> None:
    run = runs[name]
    text = section(notes, RUN_HEADINGS[name])
    for arm in run.arms:
        assert _arm_row(arm, labels) in text
    for mode in Mode:
        routed = score_usage(routed_answers(run, mode), labels)
        assert (
            f"| {mode.value} | as routed | {routed.exact} of 20 | {routed.accepted} of 20 | | |"
            in text
        )
    assert text.count("| as routed |") == 2
    assert text.count("`gpt-4o-mini` |") >= 2


def test_stored_run_usage_scores(runs: dict[str, AccuracyRun], labels: UsageLabels) -> None:
    def scores(name: str) -> list[tuple[int, int]]:
        run = runs[name]
        answers = [arm.answers for arm in run.arms]
        answers += [routed_answers(run, mode) for mode in Mode]
        found = [score_usage(each, labels) for each in answers]
        assert all(score.findings == score.classified == 20 for score in found)
        return [(score.exact, score.accepted) for score in found]

    # basic mini, basic 4o, full mini, full 4o, basic as routed, full as routed
    assert scores("first run") == [(18, 18), (17, 17), (16, 16), (18, 20), (17, 17), (16, 18)]
    assert scores("second run") == [(9, 11), (6, 8), (9, 10), (8, 10), (7, 9), (6, 8)]
    assert scores("third run") == [(17, 17), (17, 17), (16, 16), (18, 20), (17, 17), (16, 18)]


def test_notes_say_every_arm_answered(runs: dict[str, AccuracyRun], notes: str) -> None:
    for run in runs.values():
        assert all(answer.classified for arm in run.arms for answer in arm.answers)
    assert "Every arm gave an answer for all 20 findings." in notes


@pytest.mark.parametrize("name", RUN_NAMES)
def test_notes_agreement_table_is_the_run(
    name: str, runs: dict[str, AccuracyRun], by_model: set[FindingKey], notes: str
) -> None:
    run = runs[name]
    text = section(notes, RUN_HEADINGS[name])
    by_scanner = set(run.keys()) - by_model
    assert (len(by_model), len(by_scanner)) == (13, 7)
    for mode in Mode:
        same = mode_agreement(run, mode)
        decided = mode_agreement(run, mode, only=by_model)
        fixed = mode_agreement(run, mode, only=by_scanner)
        assert (same.both_classified, decided.both_classified, fixed.both_classified) == (20, 13, 7)
        assert same.same_difficulty == decided.same_difficulty + fixed.same_difficulty
        cells = [f"{same.same_usage} of 20", f"{same.same_difficulty} of 20"]
        if name == "third run":
            cells.append(f"{fixed.same_difficulty} of 7")
        cells.append(f"{decided.same_difficulty} of 13")
        assert f"| {mode.value} | " + " | ".join(cells) + " |" in text


def test_stored_run_agreement(runs: dict[str, AccuracyRun], by_model: set[FindingKey]) -> None:
    def found(name: str) -> list[tuple[int, int, int]]:
        run = runs[name]
        return [
            (
                mode_agreement(run, mode).same_usage,
                mode_agreement(run, mode).same_difficulty,
                mode_agreement(run, mode, only=by_model).same_difficulty,
            )
            for mode in Mode
        ]

    # (same usage, same difficulty, same difficulty where the model decides): basic, full
    assert found("first run") == [(19, 5, 1), (14, 6, 3)]
    assert found("second run") == [(11, 10, 3), (9, 11, 4)]
    assert found("third run") == [(18, 8, 1), (14, 11, 4)]


def test_the_settled_findings_have_one_difficulty_in_every_arm_since_the_rule(
    runs: dict[str, AccuracyRun],
    settled: dict[FindingKey, MigrationDifficulty],
    labels: UsageLabels,
    notes: str,
) -> None:
    for name in ("second run", "third run"):
        for arm in runs[name].arms:
            for answer in arm.answers:
                if answer.key in settled:
                    assert answer.migration_difficulty is settled[answer.key]
            assert score_difficulty(arm.answers, labels, only=set(settled)) == DifficultyScore(
                7, 7, 7, 7
            )
    # Before the rule no arm gave any of the seven the value the rule gives.
    for arm in runs["first run"].arms:
        assert score_difficulty(arm.answers, labels, only=set(settled)).exact == 0
    third = section(notes, RUN_HEADINGS["third run"])
    assert "The 7 findings the scanner settles have one difficulty in every arm." in third
    assert "That is by construction, since no model takes part." in third


@pytest.mark.parametrize("name", ["first run", "third run"])
def test_notes_difficulty_table_is_the_run(
    name: str, runs: dict[str, AccuracyRun], notes: str
) -> None:
    text = section(notes, RUN_HEADINGS[name])
    for arm in runs[name].arms:
        counts = difficulty_counts(arm.answers)
        cells = " | ".join(str(counts[level]) for level in MigrationDifficulty)
        assert f"| {arm.mode.value} | `{arm.model}` | {cells} |" in text
        assert counts[MigrationDifficulty.LOW] == (0 if name == "first run" else 4)
    assert list(MigrationDifficulty) == [
        MigrationDifficulty.LOW,
        MigrationDifficulty.MEDIUM,
        MigrationDifficulty.HIGH,
        MigrationDifficulty.UNKNOWN,
    ]
    assert "| Classifier | Model | LOW | MEDIUM | HIGH | UNKNOWN |" in text


def test_notes_on_the_first_run_difficulty(runs: dict[str, AccuracyRun], notes: str) -> None:
    text = section(notes, RUN_HEADINGS["first run"])
    assert "The two models agree on the difficulty of about a quarter of the findings." in text
    assert "No arm gave LOW for any finding" in text
    assert "said more about which model the router chose than about the code" in text


def test_notes_name_the_routed_full_mode_misses(
    runs: dict[str, AccuracyRun], labels: UsageLabels, notes: str
) -> None:
    first_run = runs["first run"]
    by_key = labels.by_key()

    def missed(run: AccuracyRun) -> list[tuple[str, int, UsageCategory | None]]:
        routed = routed_answers(run, Mode.FULL)
        return [
            (a.file, a.line_number, a.usage_category)
            for a in routed
            if a.usage_category is not by_key[a.key].usage_category
        ]

    assert missed(first_run) == [
        ("BLS12Verifier.sol", 6, UsageCategory.ZK_PROOF_VERIFICATION),
        ("BLS12Verifier.sol", 7, UsageCategory.ZK_PROOF_VERIFICATION),
        ("ERC20Permit.sol", 15, UsageCategory.AUTH_SIGNER_CHECK),
        ("Safe.sol", 329, UsageCategory.AUTH_SIGNER_CHECK),
    ]
    assert "Full mode as routed misses four labels:" in section(notes, RUN_HEADINGS["first run"])
    assert missed(runs["third run"]) == missed(first_run)
    assert "Full mode as routed misses the same four labels." in section(
        notes, RUN_HEADINGS["third run"]
    )
    models = {arm.model: {a.key: a for a in arm.answers} for arm in first_run.arms_of(Mode.FULL)}
    assert models[MINI][("ERC20Permit.sol", 15, "ECDSA.")].routed
    assert models[MINI][("Safe.sol", 329, "ecrecover")].routed
    for line in (315, 325):
        key = ("Safe.sol", line, "isValidSignature" if line == 315 else "ecrecover")
        assert models[BIG][key].routed
        assert models[BIG][key].usage_category is UsageCategory.MULTISIG_THRESHOLD
    assert models[BIG][("BLS12Verifier.sol", 6, "0x0b")].routed
    basic_mini = {a.key: a for a in first_run.arms_of(Mode.BASIC)[0].answers}
    assert (
        basic_mini[("ERC20Permit.sol", 15, "ECDSA.")].usage_category is UsageCategory.TOKEN_PERMIT
    )
    assert "The same model in basic mode named `TOKEN_PERMIT`." in notes
    assert "Lines 315 and 325 of the same function went to `gpt-4o`" in notes


def test_no_arm_says_low_where_a_contract_signer_is_accepted_until_the_scanner_does(
    runs: dict[str, AccuracyRun], notes: str
) -> None:
    accepting = {
        ("Safe.sol", 315),
        ("Safe.sol", 325),
        ("Safe.sol", 329),
        ("SignatureChecker.sol", 20),
    }
    supports = {
        sink_key(sink)[:2]: str(sink["signer_support"])
        for file in golden_files()
        for sink in file.sinks
    }
    assert {key for key, support in supports.items() if support == "KEY_OR_CONTRACT"} == accepting
    for name, run in runs.items():
        for arm in run.arms:
            for answer in arm.answers:
                if (answer.file, answer.line_number) in accepting:
                    low = answer.migration_difficulty is MigrationDifficulty.LOW
                    assert low is (name != "first run")
    assert (
        "The four findings where the code accepts a contract signer are LOW, which no arm of "
        "the first run said." in section(notes, RUN_HEADINGS["third run"])
    )


def test_notes_on_what_went_wrong_in_the_second_run(
    runs: dict[str, AccuracyRun], labels: UsageLabels, by_model: set[FindingKey], notes: str
) -> None:
    text = section(notes, RUN_HEADINGS["second run"])
    first, second = runs["first run"], runs["second run"]
    before = score_usage(routed_answers(first, Mode.FULL), labels).exact
    after = score_usage(routed_answers(second, Mode.FULL), labels).exact
    assert f"Full mode as routed fell from {before} of 20 to {after} of 20." in text
    assert (before, after) == (16, 6)

    full = {arm.model: {a.key: a for a in arm.answers} for arm in second.arms_of(Mode.FULL)}
    keys = [key for key in second.keys() if key[0] in P256_AND_RSA]
    by_key = labels.by_key()
    assert len(keys) == 7
    assert all(by_key[key].usage_category is UsageCategory.AUTH_SIGNER_CHECK for key in keys)
    assert all(full[MINI][key].usage_category is UsageCategory.OTHER for key in keys)
    as_proof = [
        key for key in keys if full[BIG][key].usage_category is UsageCategory.ZK_PROOF_VERIFICATION
    ]
    assert len(as_proof) == len(keys) - 1
    assert (
        "For the six P-256 findings and the RSA finding, which the labels name "
        "`AUTH_SIGNER_CHECK`, `gpt-4o-mini` answered `OTHER` and `gpt-4o` answered "
        "`ZK_PROOF_VERIFICATION` for all but one." in text
    )
    ecdsa = ("ECDSA.sol", 148, "ecrecover")
    assert {full[model][ecdsa].usage_category for model in (MINI, BIG)} == {UsageCategory.OTHER}
    assert "Both answered `OTHER` for `ECDSA.sol` line 148." in text
    # The sentence the models misread is the scanner's own, for a line that checks no account.
    sentence = "Works on a key, a proof or a number passed to it. No account is recovered or asked."
    assert sentence in text
    notes_of_scanner = {str(sink["signer_note"]) for file in golden_files() for sink in file.sinks}
    assert sentence in notes_of_scanner

    decided = mode_agreement(second, Mode.FULL, only=by_model)
    assert (
        f"the two models gave the same value for {decided.same_difficulty} of "
        f"{decided.both_classified} findings in full mode" in text
    )
    assert all(
        full[BIG][key].migration_difficulty is MigrationDifficulty.MEDIUM for key in by_model
    )
    p256 = [key for key in second.keys() if key[0] == "P256.sol"]
    assert len(p256) == 6
    assert all(full[MINI][key].migration_difficulty is MigrationDifficulty.HIGH for key in p256)
    assert (
        "`gpt-4o` now said MEDIUM for all 13 and `gpt-4o-mini` said HIGH for all six P-256 "
        "findings" in text
    )
    routed = score_difficulty(routed_answers(second, Mode.FULL), labels, only=by_model)
    assert (
        f"for {routed.exact} of the {routed.findings}, and {routed.accepted} counting an "
        "accepted value" in text
    )
    assert (routed.exact, routed.accepted, routed.findings) == (3, 4, 13)
    rise = (
        mode_agreement(first, Mode.FULL).same_difficulty,
        mode_agreement(second, Mode.FULL).same_difficulty,
    )
    assert f"from {rise[0]} to {rise[1]} of 20 in full mode" in text
    assert "So the prompt changes were taken out again." in text


def test_notes_on_what_the_third_run_shows(
    runs: dict[str, AccuracyRun], labels: UsageLabels, by_model: set[FindingKey], notes: str
) -> None:
    text = section(notes, RUN_HEADINGS["third run"])
    first, third = runs["first run"], runs["third run"]
    basic_mini = [score_usage(run.arms[0].answers, labels).exact for run in (first, third)]
    assert basic_mini == [18, 17]
    assert (
        f"Basic mode with `gpt-4o-mini` matched {basic_mini[1]} where the first run matched "
        f"{basic_mini[0]}, with the same prompts" in text
    )
    decided = mode_agreement(third, Mode.FULL, only=by_model)
    assert (
        f"In full mode the two models gave the same value for {decided.same_difficulty} of the "
        f"{decided.both_classified}." in text
    )
    full = {arm.model: arm for arm in third.arms_of(Mode.FULL)}
    high = sum(
        a.migration_difficulty is MigrationDifficulty.HIGH
        for a in full[BIG].answers
        if a.key in by_model
    )
    medium = sum(
        a.migration_difficulty is MigrationDifficulty.MEDIUM
        for a in full[MINI].answers
        if a.key in by_model
    )
    assert (
        f"`gpt-4o` said HIGH for {high} of them and `gpt-4o-mini` said MEDIUM for {medium}." in text
    )
    assert (high, medium) == (12, 9)
    assert "This is not fixed by this run." in text
    assert "A second rule, added later and described below, settles them." in text


def test_notes_on_how_far_two_runs_of_the_same_prompts_differ(
    runs: dict[str, AccuracyRun], by_model: set[FindingKey], notes: str
) -> None:
    first, third = runs["first run"], runs["third run"]
    usage = 0
    difficulty = 0
    for one, other in zip(first.arms, third.arms, strict=True):
        for a, b in zip(one.answers, other.answers, strict=True):
            usage += a.usage_category is not b.usage_category
            if a.key in by_model:
                difficulty += a.migration_difficulty is not b.migration_difficulty
    assert (
        f"They differ by {usage} usage answer, and by {difficulty} of the difficulty answers a "
        "model decides." in section(notes, "## Limits")
    )
    assert (usage, difficulty) == (1, 3)


def test_notes_and_readme_give_the_cost_of_the_three_runs(
    runs: dict[str, AccuracyRun], notes: str, readme: str
) -> None:
    cost = sum(run.cost_usd for run in runs.values())
    calls = sum(run.calls for run in runs.values())
    assert f"The three runs cost ${cost:.4f} together." in notes
    assert f"The three runs cost ${cost:.4f} for {calls} calls." in readme
    assert (f"{cost:.4f}", calls) == ("0.3453", 290)


# --- The rule, as the notes give it ------------------------------------------------------


def test_notes_table_of_the_rule_is_the_rule(notes: str) -> None:
    text = section(notes, "## How migration difficulty is decided")
    assert len(SETTLED_DIFFICULTY) == 6
    assert "Six of its answers settle the difficulty:" in text
    for support, difficulty in SETTLED_DIFFICULTY.items():
        row = f"| `{support.value}` | {difficulty.value} | {SETTLED_DIFFICULTY_REASONS[support]} |"
        assert row in text
    assert text.count("\n| `") == len(SETTLED_DIFFICULTY)
    for support in SignerSupport:
        if support not in SETTLED_DIFFICULTY:
            assert f"`{support.value}` is a line" in text
    assert "`SETTLED_DIFFICULTY` in `src/schemas/audit_schema.py`" in text
    assert "The scanner's other answers settle nothing by themselves." in text
    assert "In the three runs the model decided the other 13." in text


def test_notes_table_of_the_rule_by_kind_is_the_rule(notes: str, labels: UsageLabels) -> None:
    text = section(notes, RULE_BY_KIND_HEADING)
    for kind, difficulty in SETTLED_WITHOUT_SIGNER.items():
        row = f"| `{kind.value}` | {difficulty.value} | {SETTLED_WITHOUT_SIGNER_REASONS[kind]} |"
        assert row in text
    assert text.count("\n| `") == len(SETTLED_WITHOUT_SIGNER) == 6
    assert "`SETTLED_WITHOUT_SIGNER` in `src/schemas/audit_schema.py`" in text
    files = golden_files()
    by_signer = settled_by_scanner(files)
    by_kind = {
        key: value
        for key, value in settled_by_scanner(files, by_kind=True).items()
        if key not in by_signer
    }
    spread = Counter(by_kind.values())
    assert (
        f"the rule gives that value for all {len(by_kind)}: {spread[MigrationDifficulty.MEDIUM]} "
        f"MEDIUM, {spread[MigrationDifficulty.HIGH]} HIGH and "
        f"{spread[MigrationDifficulty.UNKNOWN]} UNKNOWN." in text
    )
    by_key = labels.by_key()
    assert all(by_key[key].migration_difficulty is value for key, value in by_kind.items())
    second = sum(bool(by_key[key].difficulty_also_accepted) for key in by_kind)
    assert f"The labels of {second} of the {len(by_kind)} also accept a second value." in text
    # The limits of the agreement and of the rule are said beside it.
    assert "its first draft had P-256 and RSA as HIGH and was changed to follow them" in text
    assert "It reads the kind of line and not the use." in text
    assert "so the three runs keep their 7 and 13" in text
    assert (
        f"A run made from {SETTLED_BY_KIND_FROM[-2:]} December on is split by both rules." in text
    )
    # What the rule changed among the difficulties a model had given, as stored before it.
    assert (
        "the rule changed 10: 6 from HIGH to MEDIUM, 3 to UNKNOWN (2 from MEDIUM and 1 from "
        "HIGH) and 1 from MEDIUM to HIGH." in text
    )


def test_notes_name_the_golden_findings_the_scanner_settles(
    settled: dict[FindingKey, MigrationDifficulty], by_model: set[FindingKey], notes: str
) -> None:
    text = section(notes, "## How migration difficulty is decided")
    by_value: dict[MigrationDifficulty, list[tuple[str, int]]] = {}
    for key, difficulty in sorted(settled.items()):
        by_value.setdefault(difficulty, []).append(key[:2])
    assert by_value == {
        MigrationDifficulty.LOW: [
            ("Safe.sol", 315),
            ("Safe.sol", 325),
            ("Safe.sol", 329),
            ("SignatureChecker.sol", 20),
        ],
        MigrationDifficulty.HIGH: [
            ("CompatibilityFallbackHandler.sol", 9),
            ("ERC20Permit.sol", 15),
        ],
        MigrationDifficulty.UNKNOWN: [("ECDSA.sol", 148)],
    }
    assert (
        f"Of the 20 golden findings the signer answer settles {len(settled)}: the three in "
        "`Safe.sol` and the one in `SignatureChecker.sol` as LOW, "
        "`CompatibilityFallbackHandler.sol` line 9 and `ERC20Permit.sol` line 15 as HIGH, and "
        "`ECDSA.sol` line 148 as UNKNOWN. In the three runs the model decided the other "
        f"{len(by_model)}." in text
    )


def test_notes_say_what_the_difficulty_labels_are_worth(labels: UsageLabels, notes: str) -> None:
    assert labels.difficulty_blind is True
    text = section(notes, "## The labels")
    assert "### The difficulty labels" in text
    assert "before any answer given under that definition had been seen" in text
    assert "It does not show that the rule is right." in text
    assert "the label follows a definition that the prompts no longer hold" in text
    limits = section(notes, "## Limits")
    assert (
        "the labels of the 7 findings the signer answer settles are the rule's own answers"
        in limits
    )
    assert "The settling rules are rules the project chose." in limits
    assert "written to agree with the labels of the other 13" in limits


def test_committed_difficulty_labels(labels: UsageLabels) -> None:
    by_file: dict[str, set[tuple[str, tuple[str, ...]]]] = {}
    for label in labels.labels:
        accepted = tuple(level.value for level in label.difficulty_also_accepted)
        by_file.setdefault(label.file, set()).add((label.migration_difficulty.value, accepted))
    assert by_file == {
        "BLS12Verifier.sol": {("HIGH", ("UNKNOWN",))},
        "CompatibilityFallbackHandler.sol": {("HIGH", ())},
        "ECDSA.sol": {("UNKNOWN", ())},
        "ERC20Permit.sol": {("HIGH", ())},
        "Groth16Verifier.sol": {("HIGH", ())},
        "Modexp.sol": {("UNKNOWN", ("MEDIUM",))},
        "P256.sol": {("MEDIUM", ("UNKNOWN",))},
        "RSA.sol": {("MEDIUM", ())},
        "Safe.sol": {("LOW", ())},
        "SignatureChecker.sol": {("LOW", ())},
    }


# --- The stored classifications, the README and the site ---------------------------------


def test_notes_figures_of_the_stored_classifications(notes: str, readme: str) -> None:
    stored = json.loads(
        (REPO_ROOT / "website" / "data" / "classified_findings.json").read_text(encoding="utf-8")
    )["classifications"]
    text = section(notes, "## The stored classifications")
    by_model = Counter(entry["model"] for entry in stored)
    assert (
        f"`gpt-4o-mini` answered {by_model[MINI]} of the {len(stored)} and `gpt-4o` answered "
        f"{by_model[BIG]}." in text
    )
    who = Counter(entry["difficulty_by"] for entry in stored)
    spread = Counter(entry["migration_difficulty"] for entry in stored)
    assert set(who) == {"SCANNER"}
    assert (
        f"With the second rule the scanner settles {who['SCANNER']} of the {len(stored)}: "
        f"{spread['HIGH']} as HIGH, {spread['UNKNOWN']} as UNKNOWN, {spread['MEDIUM']} as MEDIUM "
        f"and {spread['LOW']} as LOW." in text
    )
    assert "No published difficulty is a model's estimate." in text
    # What the signer answer alone settles is the stored reasons of the first table.
    by_signer = Counter(
        entry["migration_difficulty"]
        for entry in stored
        if entry["difficulty_reason"] in SETTLED_DIFFICULTY_REASONS.values()
    )
    signer_settled = sum(by_signer.values())
    assert (
        f"By the signer answer alone the scanner settled {signer_settled} of the {len(stored)}: "
        f"{by_signer['HIGH']} as HIGH, {by_signer['UNKNOWN']} as UNKNOWN and {by_signer['LOW']} "
        "as LOW." in text
    )
    assert (signer_settled, len(stored) - signer_settled) == (28, 17)
    # The model's values for the other 17 are no longer in the file. The notes keep them
    # as they were stored before issue #238.
    assert "The other 17 kept the model's value: 10 HIGH and 7 MEDIUM." in text
    assert (
        "`gpt-4o` had answered 12 of the 17 and given HIGH for 10, and `gpt-4o-mini` had "
        "answered 5 and given MEDIUM for all 5." in text
    )
    assert (
        f"The signer answer settles 7 of the 20 golden findings and {signer_settled} of the "
        f"{len(stored)} stored classifications." in readme
    )
    assert (
        f"so the scanner now settles 20 of the 20 and {who['SCANNER']} of the {len(stored)}, and "
        "no published difficulty is a model's estimate." in readme
    )


def test_readme_figures_are_the_stored_runs(
    runs: dict[str, AccuracyRun], labels: UsageLabels, by_model: set[FindingKey], readme: str
) -> None:
    first, second, third = (runs[name] for name in RUN_NAMES)
    routed = score_usage(routed_answers(third, Mode.FULL), labels)
    full = {arm.model: arm for arm in third.arms_of(Mode.FULL)}
    big = score_usage(full[BIG].answers, labels)
    mini = score_usage(full[MINI].answers, labels)
    assert "In the third run, on 22 December 2026," in readme
    assert (
        f"named the labelled usage category for {routed.exact} of the {routed.findings} findings, "
        f"and for {routed.accepted} counting a category the label accepts" in readme
    )
    assert (
        f"With `gpt-4o` answering every finding it was {big.exact} of 20, and with "
        f"`gpt-4o-mini` {mini.exact} of 20." in readme
    )
    same = mode_agreement(first, Mode.FULL)
    before = {arm.model: arm for arm in first.arms_of(Mode.FULL)}
    assert (
        f"In the first run the two models gave the same migration difficulty for "
        f"{same.same_difficulty} of the {same.both_classified} findings in full mode: "
        f"`gpt-4o-mini` said MEDIUM for "
        f"{difficulty_counts(before[MINI].answers)[MigrationDifficulty.MEDIUM]} and `gpt-4o` said "
        f"HIGH for {difficulty_counts(before[BIG].answers)[MigrationDifficulty.HIGH]}." in readme
    )
    fell = [score_usage(routed_answers(run, Mode.FULL), labels).exact for run in (first, second)]
    assert f"The usage category as routed fell from {fell[0]} of 20 to {fell[1]} of 20" in readme
    decided = mode_agreement(third, Mode.FULL, only=by_model)
    assert (
        f"in the third run the two models gave the same estimate for {decided.same_difficulty} "
        f"of those {decided.both_classified} findings" in readme
    )
    assert "(evals/classification/README.md)" in readme


def test_readme_gives_the_rule_as_it_is(readme: str) -> None:
    assert (
        "A line where a contract signer is accepted is LOW, a line where only a key holder can "
        "sign, the signature is passed on as `v, r, s`, or a contract signer is handed a "
        "signature of fixed length is HIGH, and a library line with no caller in its file is "
        "UNKNOWN." in readme
    )
    assert (
        "P-256 or RSA verification on values passed to it is MEDIUM: the check has to be "
        "replaced and its key holders need new keys, and no account has to move. A pairing "
        "precompile, and `ecrecover` used to multiply a point, is HIGH: something outside the "
        'code changes with it. Modular exponentiation is UNKNOWN, shown as "Depends on the use".'
        in readme
    )
    assert (
        "the rule was written after the labels by their author, and was changed once to follow "
        "them" in readme
    )
    assert "It reads the kind of line and not the use" in readme
    assert "The settling rules are rules the project chose" in readme
    by_value: dict[MigrationDifficulty, set[SignerSupport]] = {}
    for support, difficulty in SETTLED_DIFFICULTY.items():
        by_value.setdefault(difficulty, set()).add(support)
    assert by_value == {
        MigrationDifficulty.LOW: {SignerSupport.KEY_OR_CONTRACT, SignerSupport.CONTRACT_ONLY},
        MigrationDifficulty.HIGH: {
            SignerSupport.KEY_ONLY,
            SignerSupport.CALLEE_DECIDES,
            SignerSupport.CONTRACT_FIXED_LENGTH,
        },
        MigrationDifficulty.UNKNOWN: {SignerSupport.CALLERS_UNKNOWN},
    }


def test_the_site_figure_is_the_third_run(
    runs: dict[str, AccuracyRun], by_model: set[FindingKey]
) -> None:
    script = (REPO_ROOT / "website" / "index.js").read_text(encoding="utf-8")
    decided = mode_agreement(runs["third run"], Mode.FULL, only=by_model)
    figure = (
        f'const ESTIMATES_SHARED = "{decided.same_difficulty} of the {decided.both_classified}";'
    )
    assert figure in script
    assert script.count("ESTIMATES_SHARED") == 2
    assert f"In a test on {len(runs['third run'].keys())} findings" in script


def test_notes_say_what_no_product_path_uses(notes: str) -> None:
    """Basic mode is measured and nothing in the product calls it."""
    callers = [
        path
        for path in (REPO_ROOT / "src").rglob("*.py")
        if "classify_sink_with_guardrails" in path.read_text(encoding="utf-8")
        or "classify_sinks_with_guardrails" in path.read_text(encoding="utf-8")
    ]
    assert sorted(path.relative_to(REPO_ROOT).as_posix() for path in callers) == [
        "src/llm/__init__.py",
        "src/llm/guarded_classifier.py",
    ]
    pipeline = (REPO_ROOT / "src" / "pipeline" / "audit.py").read_text(encoding="utf-8")
    assert "classify_sinks_for_full_mode" in pipeline
    assert "Nothing in the product uses basic mode." in notes


def test_notes_files_exist(notes: str) -> None:
    text = section(notes, "## Files")
    assert "`../golden_dataset/expected_usage.json`" in text
    names = [path.name for _, path in STORED_RUNS]
    for name in names:
        assert f"| `{name}` |" in text
    assert sorted(path.name for path in NOTES.parent.iterdir()) == ["README.md", *names]
    assert "python -m llm.corpus_classifier --settle" in section(notes, "## Running it")


def test_the_environment_is_not_read_for_a_key_by_default_command(
    no_network: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("PQC_LIVE_LLM_EVAL", raising=False)
    assert main([]) == 0
    assert "first run" in capsys.readouterr().out
    assert "LLM_API_KEY" not in os.environ
