"""The pilot survey's files and the check of its answers against hand labels (#147, #154, #161).

No test makes a network call: the survey was run three times and the results of every run
are committed.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest
from evals import survey_check
from evals.survey_check import (
    FIRST_LABELS_PATH,
    FIRST_RESULTS_PATH,
    LABEL_VALUES,
    LABELS_PATH,
    MAX_WHY_CHARS,
    RESULTS_PATH,
    SAMPLE_SIZE,
    SECOND_RESULTS_PATH,
    SELECTION_PATH,
    Agreement,
    HandLabel,
    HandLabels,
    SecondReader,
    SinkPosition,
    SurveyCheckError,
    compare,
    draw_sample,
    eligible_positions,
    format_agreement,
    load_labels,
    load_survey,
    main,
)
from pydantic import ValidationError

from deployed.selection import Selection
from deployed.survey import KeyOnlyScope, Status, Survey, SurveyRecord, Verdict, summarise
from schemas.audit_schema import SignerSupport

REPO_ROOT = Path(__file__).resolve().parents[1]


def _address(number: int) -> str:
    return "0x" + f"{number:040x}"


def _survey(answers_by_rank: list[list[str]]) -> Survey:
    """A survey with one scanned contract per rank, holding one sink per answer given."""
    count = len(answers_by_rank)
    entries = [
        {"rank": rank, "address": _address(rank), "transactions": 10 * (count - rank + 1)}
        for rank in range(1, count + 1)
    ]
    selection = {
        "chain_id": 1,
        "first_block": 10,
        "last_block": 30,
        "step": 10,
        "blocks_sampled": 3,
        "transactions_counted": 100_000,
        "code_block": 30,
        "skipped_without_code": 0,
        "skipped_delegations": 0,
        "entries": entries,
    }
    records = []
    for entry, answers in zip(entries, answers_by_rank, strict=True):
        contract = {
            "address": entry["address"],
            "role": "contract",
            "name": f"C{entry['rank']}",
            "match": "exact_match",
            "sources_published": 1,
            "sources_scanned": 1,
            "sources_digest": "0" * 64,
            "entry_points_found": True,
            "sinks": [
                {
                    "source": "src/T.sol",
                    "line": line,
                    "pattern": "ecrecover",
                    "signer_support": answer,
                    "note": f"note {line}",
                }
                for line, answer in enumerate(answers, start=1)
            ],
        }
        records.append(
            {**entry, "status": "SCANNED", "verdict": "NOT_SCANNED", "contracts": [contract]}
        )
    for record in records:
        answers = {sink["signer_support"] for sink in record["contracts"][0]["sinks"]}
        if "KEY_ONLY" in answers:
            record["verdict"] = "KEY_ONLY_PATH"
        elif answers & {
            "CALLEE_DECIDES",
            "CALLERS_UNKNOWN",
            "NOT_ASSESSED",
            "CONTRACT_FIXED_LENGTH",
        }:
            record["verdict"] = "UNDETERMINED"
        elif answers & {"CONTRACT_ONLY", "KEY_OR_CONTRACT"}:
            record["verdict"] = "CONTRACT_SIGNERS_ACCEPTED"
        else:
            record["verdict"] = "NO_SIGNATURE_CHECK"
    parsed = [SurveyRecord.model_validate(record) for record in records]
    return Survey.model_validate(
        {
            "selection": selection,
            "records": records,
            "summary": summarise(parsed).model_dump(mode="json"),
        }
    )


def _label(rank: int, line: int, expected: str, **overrides: Any) -> dict[str, Any]:
    label: dict[str, Any] = {
        "rank": rank,
        "address": _address(rank),
        "role": "contract",
        "contract": f"C{rank}",
        "source": "src/T.sol",
        "line": line,
        "pattern": "ecrecover",
        "expected": expected,
        "why": "Read from the source.",
    }
    label.update(overrides)
    return label


def _labels(*labels: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "question": "Who can sign?",
        "eligible": 10,
        "seed": 7,
        "seen_before_labelling": "Nothing.",
        "labels": list(labels),
    }
    document.update(overrides)
    return document


# --- Which sinks can be labelled, and which are --------------------------------------------------


def test_every_sink_but_those_that_check_no_signer_is_eligible_in_order() -> None:
    survey = _survey([["KEY_ONLY", "NOT_APPLICABLE", "NOT_REACHED"], [], ["CALLEE_DECIDES"]])
    positions = eligible_positions(survey)
    assert [(position.rank, position.line) for position in positions] == [(1, 1), (1, 3), (3, 1)]
    assert positions[0] == SinkPosition(
        rank=1,
        address=_address(1),
        role="contract",
        contract="C1",
        source="src/T.sol",
        line=1,
        pattern="ecrecover",
    )


@pytest.mark.parametrize("answer", sorted(set(SignerSupport) - {SignerSupport.NOT_APPLICABLE}))
def test_each_other_answer_is_eligible(answer: SignerSupport) -> None:
    assert len(eligible_positions(_survey([[answer.value]]))) == 1


def test_sample_is_every_eligible_sink_when_there_are_few() -> None:
    survey = _survey([["KEY_ONLY"] * 3, ["KEY_OR_CONTRACT"] * 2])
    assert draw_sample(survey, seed=1) == eligible_positions(survey)
    assert draw_sample(survey, seed=1, size=5) == eligible_positions(survey)
    assert len(draw_sample(survey, seed=1, size=3)) == 3


def test_sample_of_many_is_drawn_with_the_seed_and_kept_in_order() -> None:
    survey = _survey([["KEY_ONLY"] * 40, ["KEY_OR_CONTRACT"] * 40])
    eligible = eligible_positions(survey)
    sample = draw_sample(survey, seed=147)
    assert len(sample) == SAMPLE_SIZE == 25
    keys = [position.key for position in sample]
    assert keys == sorted(set(keys))
    assert set(keys) <= {position.key for position in eligible}
    assert draw_sample(survey, seed=147) == sample
    assert draw_sample(survey, seed=148) != sample
    assert sample != eligible[:SAMPLE_SIZE]
    assert len(draw_sample(survey, seed=147, size=4)) == 4


def test_sink_left_out_is_never_drawn() -> None:
    survey = _survey([["KEY_ONLY"] * 40, ["KEY_OR_CONTRACT"] * 40])
    eligible = eligible_positions(survey)
    earlier = draw_sample(survey, seed=147)
    left_out = {position.key for position in earlier}
    later = draw_sample(survey, seed=154, left_out=left_out)
    assert len(later) == SAMPLE_SIZE
    assert not left_out & {position.key for position in later}
    assert later == draw_sample(survey, seed=154, left_out=sorted(left_out))
    remaining = [position for position in eligible if position.key not in left_out]
    assert set(position.key for position in later) <= {position.key for position in remaining}
    assert later != draw_sample(survey, seed=154)


def test_sample_is_every_sink_not_left_out_when_few_remain() -> None:
    survey = _survey([["KEY_ONLY"] * 20, ["KEY_OR_CONTRACT"] * 20])
    eligible = eligible_positions(survey)
    left_out = [position.key for position in eligible[:30]]
    assert draw_sample(survey, seed=1, left_out=left_out) == eligible[30:]
    assert draw_sample(survey, seed=1, left_out=[position.key for position in eligible]) == []


def test_leaving_out_nothing_or_a_sink_the_survey_does_not_hold_changes_nothing() -> None:
    survey = _survey([["KEY_ONLY"] * 40, ["KEY_OR_CONTRACT"] * 40])
    sample = draw_sample(survey, seed=147)
    assert draw_sample(survey, seed=147, left_out=()) == sample
    stranger = (9, _address(9), "src/T.sol", 1, "ecrecover")
    assert draw_sample(survey, seed=147, left_out=[stranger]) == sample


# --- Comparing -----------------------------------------------------------------------------------


def test_comparison_counts_agreement_and_lists_each_difference() -> None:
    survey = _survey([["KEY_ONLY", "KEY_OR_CONTRACT", "NOT_REACHED"], ["CALLEE_DECIDES"]])
    labels = HandLabels.model_validate(
        _labels(
            _label(1, 1, "KEY_ONLY"),
            _label(1, 2, "NOT_REACHED"),
            _label(2, 1, "KEY_OR_CONTRACT"),
        )
    )
    agreement = compare(labels, survey)
    assert (agreement.total, agreement.agreed) == (3, 1)
    assert [(d.label.rank, d.label.line, d.found.value, d.note) for d in agreement.differences] == [
        (1, 2, "KEY_OR_CONTRACT", "note 2"),
        (2, 1, "CALLEE_DECIDES", "note 1"),
    ]
    assert format_agreement(agreement) == (
        "agreement: 1 of 3\n"
        "  rank 1 C1 src/T.sol:2 label NOT_REACHED, scanner KEY_OR_CONTRACT\n"
        "  rank 2 C2 src/T.sol:1 label KEY_OR_CONTRACT, scanner CALLEE_DECIDES"
    )


def test_full_agreement_has_no_differences() -> None:
    survey = _survey([["KEY_ONLY"]])
    agreement = compare(HandLabels.model_validate(_labels(_label(1, 1, "KEY_ONLY"))), survey)
    assert agreement == Agreement(total=1, differences=())
    assert format_agreement(agreement) == "agreement: 1 of 1"


@pytest.mark.parametrize(
    "overrides",
    [
        {"line": 9},
        {"rank": 2, "address": _address(2)},
        {"address": _address(5)},
        {"source": "src/Other.sol"},
        {"pattern": "ECDSA."},
    ],
)
def test_label_for_a_sink_the_survey_does_not_hold_is_refused(overrides: dict[str, Any]) -> None:
    survey = _survey([["KEY_ONLY"], []])
    labels = HandLabels.model_validate(_labels({**_label(1, 1, "KEY_ONLY"), **overrides}))
    with pytest.raises(SurveyCheckError, match="the survey holds no sink at rank"):
        compare(labels, survey)


# --- The labels file -----------------------------------------------------------------------------


def test_labels_round_trip_through_json() -> None:
    labels = HandLabels.model_validate(
        _labels(_label(1, 1, "KEY_ONLY"), _label(1, 2, "NOT_REACHED"))
    )
    assert HandLabels.model_validate_json(labels.model_dump_json()) == labels


def test_unknown_field_is_refused() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        HandLabels.model_validate(_labels(_label(1, 1, "KEY_ONLY"), reviewer="x"))
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        HandLabel.model_validate(_label(1, 1, "KEY_ONLY", confidence=1))
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        SinkPosition.model_validate({**_label(1, 1, "KEY_ONLY")})


@pytest.mark.parametrize("value", sorted(LABEL_VALUES))
def test_label_can_give_each_of_six_answers(value: SignerSupport) -> None:
    assert HandLabel.model_validate(_label(1, 1, value.value)).expected is value
    assert len(LABEL_VALUES) == 6


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"expected": "NOT_APPLICABLE"}, "one of the answers a label can give"),
        ({"expected": "NOT_ASSESSED"}, "one of the answers a label can give"),
        ({"expected": "CALLERS_UNKNOWN"}, "one of the answers a label can give"),
        ({"expected": "MAYBE"}, "Input should be"),
        ({"expected": None}, "Input should be"),
        ({"why": ""}, "at least 1 character"),
        ({"why": "w" * (MAX_WHY_CHARS + 1)}, "at most"),
        ({"rank": 0}, "greater than or equal to 1"),
        ({"rank": -1}, "greater than or equal to 1"),
        ({"line": 0}, "greater than or equal to 1"),
        ({"address": "0x" + "AB" * 20}, "String should match pattern"),
        ({"address": _address(1)[:-1]}, "String should match pattern"),
        ({"address": _address(1) + "\n"}, "String should match pattern"),
        ({"address": ""}, "String should match pattern"),
        ({"role": "proxy"}, "String should match pattern"),
        ({"role": "contract\n"}, "String should match pattern"),
        ({"contract": ""}, "at least 1 character"),
        ({"source": ""}, "at least 1 character"),
        ({"pattern": ""}, "at least 1 character"),
    ],
)
def test_label_that_breaks_a_rule_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        HandLabel.model_validate({**_label(1, 1, "KEY_ONLY"), **overrides})


@pytest.mark.parametrize(
    "field",
    ["rank", "address", "role", "contract", "source", "line", "pattern", "expected", "why"],
)
def test_every_label_field_is_required(field: str) -> None:
    label = _label(1, 1, "KEY_ONLY")
    del label[field]
    with pytest.raises(ValidationError, match="Field required"):
        HandLabel.model_validate(label)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (_labels(_label(1, 1, "KEY_ONLY"), _label(1, 1, "NOT_REACHED")), "labelled twice"),
        (
            _labels(_label(1, 2, "KEY_ONLY"), _label(1, 1, "NOT_REACHED")),
            "in the order of their positions",
        ),
        (
            _labels(_label(2, 1, "KEY_ONLY", address=_address(2)), _label(1, 1, "NOT_REACHED")),
            "in the order of their positions",
        ),
        (
            _labels(_label(1, 1, "KEY_ONLY"), _label(1, 2, "NOT_REACHED"), eligible=1),
            "more labels than eligible sinks",
        ),
        (_labels(_label(1, 1, "KEY_ONLY"), eligible=0), "greater than or equal to 1"),
        (_labels(_label(1, 1, "KEY_ONLY"), seed=-1), "greater than or equal to 0"),
        (_labels(_label(1, 1, "KEY_ONLY"), question=""), "at least 1 character"),
        (_labels(_label(1, 1, "KEY_ONLY"), seen_before_labelling=""), "at least 1 character"),
        (_labels(), "at least 1 item"),
    ],
)
def test_labels_file_that_breaks_a_rule_is_refused(document: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        HandLabels.model_validate(document)


@pytest.mark.parametrize(
    "field", ["question", "eligible", "seed", "seen_before_labelling", "labels"]
)
def test_every_field_of_the_labels_file_is_required(field: str) -> None:
    document = _labels(_label(1, 1, "KEY_ONLY"))
    del document[field]
    with pytest.raises(ValidationError, match="Field required"):
        HandLabels.model_validate(document)


def test_as_many_labels_as_eligible_sinks_are_accepted() -> None:
    document = _labels(_label(1, 1, "KEY_ONLY"), _label(1, 2, "NOT_REACHED"), eligible=2)
    assert len(HandLabels.model_validate(document).labels) == 2


def test_labels_file_without_the_later_fields_leaves_nothing_out_and_has_one_reader() -> None:
    labels = HandLabels.model_validate(_labels(_label(1, 1, "KEY_ONLY")))
    assert labels.left_out == 0
    assert labels.second_reader is None


def _second_reader(**overrides: Any) -> dict[str, Any]:
    reader: dict[str, Any] = {
        "who": "A second reader, given the question and the sources.",
        "agreed": 1,
        "total": 2,
        "settled": "By reading the line again.",
    }
    reader.update(overrides)
    return reader


def test_labels_file_with_the_later_fields_round_trips() -> None:
    document = _labels(
        _label(1, 1, "KEY_ONLY"),
        _label(1, 2, "NOT_REACHED"),
        left_out=25,
        second_reader=_second_reader(),
    )
    labels = HandLabels.model_validate(document)
    assert labels.left_out == 25
    assert labels.second_reader == SecondReader(**_second_reader())
    assert HandLabels.model_validate_json(labels.model_dump_json()) == labels


@pytest.mark.parametrize("agreed", [0, 2])
def test_second_reader_can_agree_on_none_or_on_all(agreed: int) -> None:
    assert SecondReader.model_validate(_second_reader(agreed=agreed)).agreed == agreed


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"who": ""}, "at least 1 character"),
        ({"settled": ""}, "at least 1 character"),
        ({"agreed": -1}, "greater than or equal to 0"),
        ({"total": 0}, "greater than or equal to 1"),
        ({"total": -1}, "greater than or equal to 1"),
        ({"agreed": 3}, "more labels agreed than were given"),
        ({"agreed": None}, "Input should be a valid integer"),
        ({"total": "many"}, "Input should be a valid integer"),
        ({"reviewer": "x"}, "Extra inputs are not permitted"),
    ],
)
def test_second_reader_that_breaks_a_rule_is_refused(
    overrides: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        SecondReader.model_validate(_second_reader(**overrides))


@pytest.mark.parametrize("field", ["who", "agreed", "total", "settled"])
def test_every_field_of_the_second_reader_is_required(field: str) -> None:
    reader = _second_reader()
    del reader[field]
    with pytest.raises(ValidationError, match="Field required"):
        SecondReader.model_validate(reader)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"left_out": -1}, "greater than or equal to 0"),
        ({"left_out": None}, "Input should be a valid integer"),
        ({"second_reader": _second_reader(total=1, agreed=1)}, "must have labelled every sink"),
        ({"second_reader": _second_reader(total=3)}, "must have labelled every sink"),
        ({"second_reader": "someone"}, "Input should be"),
    ],
)
def test_later_field_of_the_labels_file_that_breaks_a_rule_is_refused(
    overrides: dict[str, Any], message: str
) -> None:
    document = _labels(_label(1, 1, "KEY_ONLY"), _label(1, 2, "NOT_REACHED"), **overrides)
    with pytest.raises(ValidationError, match=message):
        HandLabels.model_validate(document)


# --- The committed pilot -------------------------------------------------------------------------

Pilot = tuple[Selection, HandLabels, Survey]


@pytest.fixture(scope="module")
def pilot() -> Pilot:
    """The selection, the labels of the second run's sample, and the current (fifth) run."""
    selection = Selection.model_validate_json(SELECTION_PATH.read_text(encoding="utf-8"))
    return selection, load_labels(), load_survey()


@pytest.fixture(scope="module")
def second_run() -> Survey:
    """The run the fresh sample was drawn for and both checks by reading were made on."""
    return load_survey(SECOND_RESULTS_PATH)


@pytest.fixture(scope="module")
def third_run() -> Survey:
    """The run made after the two-signers fix, before the ERC-4337 EntryPoint pattern."""
    return load_survey(survey_check.THIRD_RESULTS_PATH)


@pytest.fixture(scope="module")
def fourth_run() -> Survey:
    """The run made with the EntryPoint pattern, before a forwarding fallback was looked for."""
    return load_survey(survey_check.FOURTH_RESULTS_PATH)


# The two addresses the fifth run moved: each forwards calls to code that was not scanned (#173).
FORWARDER_RANKS = {5: "OwnedProxy", 37: "Bot"}

# The lines the fourth run added: the calls each ERC-4337 EntryPoint makes.
ENTRY_POINT_RANKS = (4, 17, 26)
ENTRY_POINT_PATTERNS = {"validateSignatures", "validateUserOp", "validatePaymasterUserOp"}


@pytest.fixture(scope="module")
def first_run() -> tuple[HandLabels, Survey]:
    return load_labels(FIRST_LABELS_PATH), load_survey(FIRST_RESULTS_PATH)


def _readme_section() -> str:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("### Pilot survey of deployed contracts")
    return readme[start : readme.index("\n### ", start + 1)]


def _current_part() -> str:
    """What the README says of the current run and of the line check: all before the verdicts."""
    section = _readme_section()
    return section[: section.index("**Check of verdicts.**")]


def _first_run_part() -> str:
    section = _readme_section()
    return section[section.index("**Earlier runs.**") : section.index("\nThe second run (")]


def _second_run_part() -> str:
    section = _readme_section()
    return section[section.index("\nThe second run (") : section.index("\nThe third run (")]


def _third_run_part() -> str:
    section = _readme_section()
    return section[section.index("\nThe third run (") : section.index("\nThe fourth run (")]


def _fourth_run_part() -> str:
    section = _readme_section()
    return section[section.index("\nThe fourth run (") : section.index("**Related work.**")]


def _answers(survey: Survey) -> dict[tuple[int, str, str, int, str], SignerSupport]:
    """The answer of every sink of ``survey``, by where the sink is."""
    return {
        (record.rank, contract.address, sink.source, sink.line, sink.pattern): sink.signer_support
        for record in survey.records
        for contract in record.contracts
        for sink in contract.sinks
    }


def _named_lines(text: str) -> list[str]:
    return sorted(re.findall(r"`([A-Za-z0-9_.]+\.sol:\d+)`", text))


def _difference_names(agreement: Agreement) -> list[str]:
    return sorted(
        f"{difference.label.source.rsplit('/', 1)[-1]}:{difference.label.line}"
        for difference in agreement.differences
    )


def _lower_bound(agreed: int, total: int) -> float:
    """The lower end of an exact 95% interval for ``agreed`` of ``total``."""

    def at_least(rate: float) -> float:
        return sum(
            math.comb(total, count) * rate**count * (1 - rate) ** (total - count)
            for count in range(agreed, total + 1)
        )

    low, high = 0.0, 1.0
    for _ in range(60):
        middle = (low + high) / 2
        low, high = (middle, high) if at_least(middle) < 0.025 else (low, middle)
    return low


def test_selection_is_the_one_fixed_before_scanning(pilot: Pilot) -> None:
    selection, _labels_file, _survey_file = pilot
    assert selection.chain_id == 1
    assert (selection.last_block, selection.step, selection.blocks_sampled) == (
        26_616_000,
        100,
        500,
    )
    assert selection.first_block == 26_566_100
    assert len(selection.entries) == 50
    assert selection.code_block >= selection.last_block


def test_every_run_was_made_on_the_committed_selection(
    pilot: Pilot, second_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    selection, _labels_file, survey = pilot
    for results in (survey, second_run, first_run[1]):
        assert results.selection == selection
        assert [record.address for record in results.records] == [
            entry.address for entry in selection.entries
        ]
        assert results.summary == summarise(results.records)


def test_first_three_runs_found_the_same_sinks_and_differ_only_in_their_answers(
    second_run: Survey, third_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    """Each of the first two fixes changed how a line is answered, not which lines are found."""
    first = first_run[1]
    for earlier, later in ((first, second_run), (second_run, third_run)):
        assert [position.key for position in eligible_positions(later)] == [
            position.key for position in eligible_positions(earlier)
        ]
        assert _answers(later).keys() == _answers(earlier).keys()
        assert later.summary.sinks == earlier.summary.sinks == 170
        assert later.summary.statuses == earlier.summary.statuses
        assert later.summary.signer_answers != earlier.summary.signer_answers


def test_fourth_run_added_nine_lines_in_the_entry_points_and_changed_no_other_answer(
    fourth_run: Survey, third_run: Survey
) -> None:
    """The EntryPoint pattern added lines. It changed the answer of none that was there."""
    before, after = _answers(third_run), _answers(fourth_run)
    assert {key: after[key] for key in before} == before
    added = sorted(key for key in after if key not in before)
    assert len(added) == 9
    assert [key[0] for key in added] == [rank for rank in ENTRY_POINT_RANKS for _ in range(3)]
    for rank in ENTRY_POINT_RANKS:
        assert {key[4] for key in added if key[0] == rank} == ENTRY_POINT_PATTERNS
    assert {key[2].rsplit("/", 1)[-1] for key in added} == {"EntryPoint.sol"}
    answers = sorted((key[4], after[key].value) for key in added if key[0] == 4)
    assert answers == [
        ("validatePaymasterUserOp", "CONTRACT_ONLY"),
        ("validateSignatures", "CALLEE_DECIDES"),
        ("validateUserOp", "CONTRACT_ONLY"),
    ]
    assert (third_run.summary.sinks, fourth_run.summary.sinks) == (170, 179)
    assert fourth_run.summary.statuses == third_run.summary.statuses
    verdicts = [
        (earlier.rank, earlier.contracts[-1].name, earlier.verdict, later.verdict)
        for earlier, later in zip(third_run.records, fourth_run.records, strict=True)
        if earlier.verdict != later.verdict
    ]
    assert verdicts == [
        (rank, "EntryPoint", Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED)
        for rank in ENTRY_POINT_RANKS
    ]
    part = " ".join(_third_run_part().split())
    assert "found the same 170 sinks with the same answers and 9 more, three in each" in part
    assert "Three verdicts moved, all from `NO_SIGNATURE_CHECK` to `UNDETERMINED`." in part
    assert "added in #165 before the fourth run" in part


def test_fifth_run_moved_two_verdicts_and_changed_no_line(pilot: Pilot, fourth_run: Survey) -> None:
    """The check for a forwarding fallback adds no line and changes no answer (#173)."""
    survey = pilot[2]
    assert _answers(survey) == _answers(fourth_run)
    assert (fourth_run.summary.sinks, survey.summary.sinks) == (179, 179)
    assert survey.summary.signer_answers == fourth_run.summary.signer_answers
    assert survey.summary.statuses == fourth_run.summary.statuses
    verdicts = {
        earlier.rank: (earlier.contracts[-1].name, earlier.verdict, later.verdict)
        for earlier, later in zip(fourth_run.records, survey.records, strict=True)
        if earlier.verdict != later.verdict
    }
    assert verdicts == {
        rank: (name, Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED)
        for rank, name in FORWARDER_RANKS.items()
    }
    for earlier, later in zip(fourth_run.records, survey.records, strict=True):
        assert earlier.key_only_scope is later.key_only_scope
        assert earlier.unscanned == later.unscanned
    part = " ".join(_fourth_run_part().split())
    assert "found the same 179 sinks with the same answers" in part
    assert (
        "Two verdicts moved, both from `NO_SIGNATURE_CHECK` to `UNDETERMINED`: OwnedProxy and "
        "the Bot at rank 37." in part
    )
    assert "since #173" in part


def test_fifth_run_says_which_contracts_forward(pilot: Pilot, fourth_run: Survey) -> None:
    survey = pilot[2]
    # The fourth run was written before a contract was asked whether it forwards.
    assert b"forwards_calls" not in survey_check.FOURTH_RESULTS_PATH.read_bytes()
    assert not any(c.forwards_calls for record in fourth_run.records for c in record.contracts)
    forwarding = {record.rank: record for record in survey.records if record.code_not_scanned}
    alone = {rank for rank, record in forwarding.items() if not record.unscanned}
    assert alone == set(FORWARDER_RANKS)
    for rank, name in FORWARDER_RANKS.items():
        record = forwarding[rank]
        assert [(c.name, c.role, c.forwards_calls) for c in record.contracts] == [
            (name, "contract", True)
        ]
        assert record.verdict == Verdict.UNDETERMINED
    assert {rank for rank in forwarding if rank not in alone} == {
        record.rank for record in survey.records if record.unscanned
    }
    # Every proxy Sourcify names an implementation for is seen to forward, and no implementation is.
    for record in survey.records:
        if len(record.contracts) > 1 or record.unscanned:
            assert record.contracts[0].forwards_calls is True
        assert not any(contract.forwards_calls for contract in record.contracts[1:])
    # No address that runs code that was not scanned is said to check nothing or to accept.
    for record in survey.records:
        if record.code_not_scanned:
            assert record.verdict in (Verdict.UNDETERMINED, Verdict.KEY_ONLY_PATH)


def test_every_run_read_the_same_sources(
    pilot: Pilot, second_run: Survey, third_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    """A change between two runs comes from the scanner, never from a source that changed."""

    def sources(survey: Survey) -> list[tuple[str, str, str, int]]:
        return [
            (contract.address, contract.name, contract.sources_digest, contract.sources_scanned)
            for record in survey.records
            for contract in record.contracts
        ]

    assert sources(pilot[2]) == sources(third_run) == sources(second_run) == sources(first_run[1])
    assert sources(pilot[2]) == sources(load_survey(survey_check.FOURTH_RESULTS_PATH))
    assert [record.unscanned for record in pilot[2].records] == [
        record.unscanned for record in second_run.records
    ]


def test_every_key_only_address_of_every_run_has_a_scope_and_no_other_has(
    pilot: Pilot, second_run: Survey, third_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    """The scope is worked out from a stored run, so the runs made before it existed have it."""
    fourth = load_survey(survey_check.FOURTH_RESULTS_PATH)
    for survey in (first_run[1], second_run, third_run, fourth, pilot[2]):
        for record in survey.records:
            assert (record.key_only_scope is not None) == (record.verdict == Verdict.KEY_ONLY_PATH)
    scopes = {
        record.contracts[-1].name: record.key_only_scope
        for record in pilot[2].records
        if record.key_only_scope is not None
    }
    assert scopes == {
        "Bot": KeyOnlyScope.EVERY_CHECK,
        "CompressedOracleV1": KeyOnlyScope.EVERY_CHECK,
        "UniversalRouter": KeyOnlyScope.SOME_CHECKS,
        "PrioUpdateRegistry": KeyOnlyScope.SOME_CHECKS,
        "AggregationRouterV6": KeyOnlyScope.SOME_CHECKS,
    }
    # PrioUpdateRegistry had no key-only path before the two-signers fix, so no scope then.
    assert second_run.records[17].key_only_scope is None
    assert third_run.records[17].key_only_scope is KeyOnlyScope.SOME_CHECKS


def test_second_run_is_kept_as_it_was_published() -> None:
    """The file both checks by reading were made on. A rerun must never replace it."""
    digest = hashlib.sha256(SECOND_RESULTS_PATH.read_bytes()).hexdigest()
    assert digest == "4b7c8acbd2b2fa3a6f1f144af2fea4b354bdef5d87bbbd764128406200e4ab77"
    assert SECOND_RESULTS_PATH.read_bytes() != RESULTS_PATH.read_bytes()


def test_third_run_is_kept_as_it_was_published() -> None:
    digest = hashlib.sha256(survey_check.THIRD_RESULTS_PATH.read_bytes()).hexdigest()
    assert digest == "7eef1fafd2ad01b86664dbcda73c3a33af73cf32ecfba020980287954339eed8"
    assert survey_check.THIRD_RESULTS_PATH.read_bytes() != RESULTS_PATH.read_bytes()
    assert survey_check.THIRD_RESULTS_PATH.read_bytes() != SECOND_RESULTS_PATH.read_bytes()


def test_fourth_run_is_kept_as_it_was_published() -> None:
    digest = hashlib.sha256(survey_check.FOURTH_RESULTS_PATH.read_bytes()).hexdigest()
    assert digest == "f6aaf316bcfe69ca22bac7045dc5e596dab80c42e5e3046de9c63c05201bcc96"
    assert survey_check.FOURTH_RESULTS_PATH.read_bytes() != RESULTS_PATH.read_bytes()
    assert (
        survey_check.FOURTH_RESULTS_PATH.read_bytes()
        != survey_check.THIRD_RESULTS_PATH.read_bytes()
    )


def test_third_run_changed_six_answers_and_one_verdict(
    second_run: Survey, third_run: Survey
) -> None:
    before, after = _answers(second_run), _answers(third_run)
    changed = sorted(
        (key[0], key[2].rsplit("/", 1)[-1], key[3], before[key].value, after[key].value)
        for key in before
        if before[key] != after[key]
    )
    assert changed == [
        (18, "ECDSA.sol", 104, "KEY_OR_CONTRACT", "KEY_ONLY"),
        (18, "PrioUpdateRegistry.sol", 251, "KEY_OR_CONTRACT", "CONTRACT_ONLY"),
        (18, "PrioUpdateRegistry.sol", 256, "KEY_OR_CONTRACT", "KEY_ONLY"),
        (18, "SignatureCheckerLib.sol", 250, "KEY_OR_CONTRACT", "CONTRACT_ONLY"),
        (25, "SingleOwnerMSCA.sol", 125, "KEY_OR_CONTRACT", "CONTRACT_ONLY"),
        (30, "SingleOwnerMSCA.sol", 125, "KEY_OR_CONTRACT", "CONTRACT_ONLY"),
    ]
    verdicts = [
        (earlier.rank, earlier.contracts[-1].name, earlier.verdict, later.verdict)
        for earlier, later in zip(second_run.records, third_run.records, strict=True)
        if earlier.verdict != later.verdict
    ]
    assert verdicts == [
        (18, "PrioUpdateRegistry", Verdict.CONTRACT_SIGNERS_ACCEPTED, Verdict.KEY_ONLY_PATH)
    ]
    part = " ".join(_second_run_part().split())
    assert "The first three runs read the same sources and found the same 170 sinks." in part
    assert f"the answers of {len(changed)} lines changed, in PrioUpdateRegistry and" in part
    assert "SingleOwnerMSCA, and one verdict moved: PrioUpdateRegistry, from" in part
    assert "from `CONTRACT_SIGNERS_ACCEPTED` to `KEY_ONLY_PATH`." in part


def test_first_run_labels_are_the_seeded_sample_and_not_a_choice(
    first_run: tuple[HandLabels, Survey],
) -> None:
    labels, survey = first_run
    assert (labels.seed, labels.left_out, labels.second_reader) == (147, 0, None)
    assert labels.eligible == len(eligible_positions(survey))
    sample = draw_sample(survey, labels.seed)
    assert [label.key for label in labels.labels] == [position.key for position in sample]


def test_labelled_sinks_are_the_seeded_sample_with_the_first_run_lines_left_out(
    pilot: Pilot, second_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    labels, survey = pilot[1], second_run
    earlier = {label.key for label in first_run[0].labels}
    assert labels.seed == 154
    assert labels.left_out == len(earlier) == SAMPLE_SIZE
    assert labels.eligible == len(eligible_positions(survey)) - labels.left_out
    sample = draw_sample(survey, labels.seed, left_out=earlier)
    assert [label.key for label in labels.labels] == [position.key for position in sample]
    for label, position in zip(labels.labels, sample, strict=True):
        assert (label.role, label.contract) == (position.role, position.contract)
    assert not earlier & {label.key for label in labels.labels}
    assert len(labels.labels) == SAMPLE_SIZE


def test_stored_results_hold_no_local_path(
    pilot: Pilot, second_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    for survey in (pilot[2], second_run, first_run[1]):
        names = {
            sink.source
            for record in survey.records
            for contract in record.contracts
            for sink in contract.sinks
        }
        assert names
        for name in names:
            assert not name.startswith(("/", "\\", "~", "file:"))
            assert re.match(r"[A-Za-z]:[\\/]", name) is None
            assert re.search(r"(^|[\\/])(users|home)[\\/]", name, re.IGNORECASE) is None
    for path in (
        RESULTS_PATH,
        SECOND_RESULTS_PATH,
        survey_check.THIRD_RESULTS_PATH,
        survey_check.FOURTH_RESULTS_PATH,
        FIRST_RESULTS_PATH,
        LABELS_PATH,
        FIRST_LABELS_PATH,
    ):
        stored = path.read_text(encoding="utf-8")
        assert "/Users/" not in stored
        assert "/home/" not in stored


def test_readme_states_the_counts_of_the_current_results(pilot: Pilot) -> None:
    _selection, _labels_file, survey = pilot
    part = _current_part()
    stated = {
        name: int(count)
        for name, count in re.findall(r"^\| `([A-Z_]+)` \| (\d+) \|", part, re.MULTILINE)
    }
    assert stated == {verdict.value: count for verdict, count in survey.summary.verdicts.items()}
    assert set(stated) == {verdict.value for verdict in Verdict}
    statuses = survey.summary.statuses
    assert f"{statuses[Status.SCANNED]} were scanned" in part
    assert f"{statuses[Status.NOT_VERIFIED]} are not verified on Sourcify" in part
    assert f"{statuses[Status.NOT_USABLE]} has verified source the scanner cannot use" in part
    eligible = len(eligible_positions(survey))
    assert f"found {survey.summary.sinks} sinks, {eligible} of them" in part
    unreached = survey.summary.signer_answers[SignerSupport.NOT_REACHED]
    assert f"{unreached} of the {eligible} are in code the deployed contract never reaches" in part
    assert "(`evals/survey/results.json`, the fifth run)" in part
    assert "It is a small sample, run five times." in part
    assert "The verdicts below are from the fifth run." in part
    assert "the fourth run" not in part.split("**Check by reading.**")[0].replace(
        "After the fourth, a comparison", ""
    )


def test_readme_states_the_agreement_of_the_run_the_check_was_made_on(
    pilot: Pilot, second_run: Survey
) -> None:
    """The measured figure is the second run's. A later run's is given as no measurement."""
    _selection, labels, survey = pilot
    agreement = compare(labels, second_run)
    part = _current_part()
    assert "This check was made on the second run (`evals/survey/second_run/results.json`)." in part
    drawn = f"{agreement.total} of the {labels.eligible} lines the first run had not labelled"
    assert f"{drawn} were drawn" in part
    assert f"a fixed seed ({labels.seed})" in part
    assert f"The scanner agreed with {agreement.agreed} of the {agreement.total}." in part
    now = compare(labels, survey)
    assert (now.agreed, now.total, agreement.agreed) == (25, 25, 24)
    after = (
        f"The third, the fourth and the fifth run agree with {now.agreed} of the same {now.total}."
    )
    assert f"{after} That is not a measurement, because the fix was written against" in part
    added = len(eligible_positions(survey)) - len(eligible_positions(second_run))
    assert f"The {added} lines the fourth run added were found after the sample was drawn" in part
    kept = f"{agreement.agreed} of {agreement.total} stays the figure for lines the scanner"
    assert f"{kept} had not been changed for." in part
    assert _named_lines(part) == _difference_names(agreement)
    stated_counts = [int(count) for count in re.findall(r"\((\d+)\) \|", part)]
    assert sum(stated_counts) == len(agreement.differences)
    for difference in agreement.differences:
        assert difference.label.contract in part
    lower = round(_lower_bound(agreement.agreed, agreement.total) * 100)
    interval = f"for {agreement.agreed} of {agreement.total} runs from {lower}% to nearly 100%"
    assert interval in part


def test_readme_states_how_the_second_reader_compared(pilot: Pilot) -> None:
    _selection, labels, _survey_file = pilot
    reader = labels.second_reader
    assert reader is not None
    assert reader.total == len(labels.labels)
    stated = f"gave the same answer for {reader.agreed} of the {reader.total} lines"
    assert stated in _current_part()
    assert "Nobody independent has checked them." in _current_part()


def test_readme_keeps_the_first_run_and_names_each_of_its_differences(
    pilot: Pilot, second_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    labels, survey = first_run
    agreement = compare(labels, survey)
    part = _first_run_part()
    verdicts = [f"`{verdict.value}` {count}" for verdict, count in survey.summary.verdicts.items()]
    assert f"counted {', '.join(verdicts[:-1])} and {verdicts[-1]}." in part
    assert f"drawn from all {labels.eligible} with a fixed seed ({labels.seed})" in part
    assert f"the scanner agreed with {agreement.agreed} of the {agreement.total}." in part
    assert _named_lines(part) == _difference_names(agreement)
    stated_counts = [int(count) for count in re.findall(r"\((\d+)\) \|", part)]
    assert sum(stated_counts) == len(agreement.differences)
    for difference in agreement.differences:
        assert difference.label.contract in part
    again = compare(labels, second_run)
    assert f"the second run agreed with {again.agreed} of the same {again.total}." in part
    assert set(_difference_names(again)) <= set(_difference_names(agreement))
    assert again.agreed == 23
    now = compare(labels, pilot[2])
    for run, part in (("fourth", _third_run_part()), ("fifth", _fourth_run_part())):
        stated = f"The {run} run agrees with {now.agreed} of the first run's {now.total} lines"
        assert f"{stated}, which again is not a measurement." in part
    assert compare(labels, load_survey(survey_check.FOURTH_RESULTS_PATH)).agreed == now.agreed
    assert now.agreed == now.total


def test_readme_keeps_the_second_run(second_run: Survey) -> None:
    part = _second_run_part()
    verdicts = [
        f"`{verdict.value}` {count}" for verdict, count in second_run.summary.verdicts.items()
    ]
    assert part.startswith("\nThe second run (`evals/survey/second_run/`) counted ")
    assert f"counted {', '.join(verdicts[:-1])} and {verdicts[-1]}." in part
    assert "fixed in #158 before the third run" in part


def test_readme_keeps_the_third_run(third_run: Survey) -> None:
    part = _third_run_part()
    verdicts = [
        f"`{verdict.value}` {count}" for verdict, count in third_run.summary.verdicts.items()
    ]
    assert part.startswith("\nThe third run (`evals/survey/third_run/`) counted ")
    assert f"counted {', '.join(verdicts[:-1])} and {verdicts[-1]}." in part


def test_readme_keeps_the_fourth_run(fourth_run: Survey) -> None:
    part = _fourth_run_part()
    verdicts = [
        f"`{verdict.value}` {count}" for verdict, count in fourth_run.summary.verdicts.items()
    ]
    assert part.startswith("\nThe fourth run (`evals/survey/fourth_run/`) counted ")
    assert f"counted {', '.join(verdicts[:-1])} and {verdicts[-1]}." in part
    assert "because Sourcify names no implementation for either" in part


def test_readme_names_the_verdicts_that_changed_between_the_first_two_runs(
    second_run: Survey, first_run: tuple[HandLabels, Survey]
) -> None:
    changed = [
        (before, after)
        for before, after in zip(first_run[1].records, second_run.records, strict=True)
        if before.verdict != after.verdict
    ]
    part = _first_run_part()
    assert "The fix moved four verdicts, all out of `UNDETERMINED`" in part
    assert len(changed) == 4
    assert {before.verdict for before, _after in changed} == {Verdict.UNDETERMINED}
    moved_to = sorted(after.verdict.value for _before, after in changed)
    assert moved_to == ["CONTRACT_SIGNERS_ACCEPTED"] * 2 + ["NO_SIGNATURE_CHECK"] * 2
    names = {after.contracts[-1].name for _before, after in changed}
    assert names == {"RelayDepository", "Ethereum_SpokePool", "MetaBridge", "RelayRouter"}
    for name in ("RelayDepository", "SpokePool", "MetaBridge", "RelayRouter"):
        assert name in part


def test_command_prints_the_agreement_of_every_run(
    pilot: Pilot,
    second_run: Survey,
    third_run: Survey,
    fourth_run: Survey,
    first_run: tuple[HandLabels, Survey],
    capsys: pytest.CaptureFixture[str],
) -> None:
    _selection, labels, survey = pilot
    first_labels, first_survey = first_run
    assert main([]) == 0
    out = capsys.readouterr().out
    assert out == (
        "First run, its own sample\n"
        f"{format_agreement(compare(first_labels, first_survey))}\n"
        "Second run, a fresh sample\n"
        f"{format_agreement(compare(labels, second_run))}\n"
        "Second run, the first run's sample\n"
        f"{format_agreement(compare(first_labels, second_run))}\n"
        "Third run, the second run's sample\n"
        f"{format_agreement(compare(labels, third_run))}\n"
        "Third run, the first run's sample\n"
        f"{format_agreement(compare(first_labels, third_run))}\n"
        "Fourth run, the second run's sample\n"
        f"{format_agreement(compare(labels, fourth_run))}\n"
        "Fourth run, the first run's sample\n"
        f"{format_agreement(compare(first_labels, fourth_run))}\n"
        "Current run, the second run's sample\n"
        f"{format_agreement(compare(labels, survey))}\n"
        "Current run, the first run's sample\n"
        f"{format_agreement(compare(first_labels, survey))}\n"
    )
    assert re.findall(r"^agreement: (\d+) of 25$", out, re.MULTILINE) == [
        "16",
        "24",
        "23",
        "25",
        "25",
        "25",
        "25",
        "25",
        "25",
    ]


def test_command_compares_each_run_with_the_right_sample(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two runs can agree alike with a sample, so the output alone cannot tell them apart."""
    loaded: dict[int, str] = {}
    real_survey, real_labels, real_compare = (
        survey_check.load_survey,
        survey_check.load_labels,
        survey_check.compare,
    )

    def survey_from(path: Path = RESULTS_PATH) -> Survey:
        survey = real_survey(path)
        loaded[id(survey)] = str(path.relative_to(survey_check.SURVEY_DIR))
        return survey

    def labels_from(path: Path = LABELS_PATH) -> HandLabels:
        labels = real_labels(path)
        loaded[id(labels)] = str(path.relative_to(survey_check.SURVEY_DIR))
        return labels

    compared: list[tuple[str, str]] = []

    def compare_and_note(labels: HandLabels, survey: Survey) -> Any:
        compared.append((loaded[id(labels)], loaded[id(survey)]))
        return real_compare(labels, survey)

    monkeypatch.setattr(survey_check, "load_survey", survey_from)
    monkeypatch.setattr(survey_check, "load_labels", labels_from)
    monkeypatch.setattr(survey_check, "compare", compare_and_note)
    assert main([]) == 0
    capsys.readouterr()
    assert compared == [
        ("first_run/hand_labels.json", "first_run/results.json"),
        ("hand_labels.json", "second_run/results.json"),
        ("first_run/hand_labels.json", "second_run/results.json"),
        ("hand_labels.json", "third_run/results.json"),
        ("first_run/hand_labels.json", "third_run/results.json"),
        ("hand_labels.json", "fourth_run/results.json"),
        ("first_run/hand_labels.json", "fourth_run/results.json"),
        ("hand_labels.json", "results.json"),
        ("first_run/hand_labels.json", "results.json"),
    ]


def test_committed_files_are_plain_json_with_a_final_newline() -> None:
    for path in (
        SELECTION_PATH,
        LABELS_PATH,
        RESULTS_PATH,
        SECOND_RESULTS_PATH,
        survey_check.THIRD_RESULTS_PATH,
        survey_check.FOURTH_RESULTS_PATH,
        FIRST_LABELS_PATH,
        FIRST_RESULTS_PATH,
    ):
        text = path.read_text(encoding="utf-8")
        assert text.endswith("}\n")
        assert isinstance(json.loads(text), dict)
    assert survey_check.SURVEY_DIR == REPO_ROOT / "evals" / "survey"
    assert survey_check.FIRST_RUN_DIR == survey_check.SURVEY_DIR / "first_run"
    assert survey_check.SECOND_RUN_DIR == survey_check.SURVEY_DIR / "second_run"
    assert SECOND_RESULTS_PATH == survey_check.SECOND_RUN_DIR / "results.json"
    assert survey_check.THIRD_RUN_DIR == survey_check.SURVEY_DIR / "third_run"
    assert survey_check.THIRD_RESULTS_PATH == survey_check.THIRD_RUN_DIR / "results.json"
    assert survey_check.FOURTH_RUN_DIR == survey_check.SURVEY_DIR / "fourth_run"
    assert survey_check.FOURTH_RESULTS_PATH == survey_check.FOURTH_RUN_DIR / "results.json"
