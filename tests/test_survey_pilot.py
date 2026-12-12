"""The pilot survey's files and the check of its answers against hand labels (#147, #154).

No test makes a network call: the survey was run twice and the results of both runs are
committed.
"""

from __future__ import annotations

import json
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
from deployed.survey import Status, Survey, SurveyRecord, Verdict, summarise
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
        elif answers & {"CALLEE_DECIDES", "CALLERS_UNKNOWN", "NOT_ASSESSED"}:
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
def test_label_can_give_each_of_five_answers(value: SignerSupport) -> None:
    assert HandLabel.model_validate(_label(1, 1, value.value)).expected is value
    assert len(LABEL_VALUES) == 5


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


@pytest.fixture(scope="module")
def pilot() -> tuple[Selection, HandLabels, Survey]:
    selection = Selection.model_validate_json(SELECTION_PATH.read_text(encoding="utf-8"))
    return selection, load_labels(), load_survey()


def _readme_section() -> str:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("### Pilot survey of deployed contracts")
    return readme[start : readme.index("\n### ", start + 1)]


def test_selection_is_the_one_fixed_before_scanning(
    pilot: tuple[Selection, HandLabels, Survey],
) -> None:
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


def test_results_were_run_on_the_committed_selection(
    pilot: tuple[Selection, HandLabels, Survey],
) -> None:
    selection, _labels_file, survey = pilot
    assert survey.selection == selection
    assert [record.address for record in survey.records] == [
        entry.address for entry in selection.entries
    ]
    assert survey.summary == summarise(survey.records)


def test_labelled_sinks_are_the_seeded_sample_and_not_a_choice(
    pilot: tuple[Selection, HandLabels, Survey],
) -> None:
    _selection, labels, survey = pilot
    assert labels.seed == 147
    assert labels.eligible == len(eligible_positions(survey))
    sample = draw_sample(survey, labels.seed)
    assert [label.key for label in labels.labels] == [position.key for position in sample]
    for label, position in zip(labels.labels, sample, strict=True):
        assert (label.role, label.contract) == (position.role, position.contract)


def test_stored_results_hold_no_local_path(pilot: tuple[Selection, HandLabels, Survey]) -> None:
    _selection, _labels_file, survey = pilot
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
    stored = RESULTS_PATH.read_text(encoding="utf-8")
    assert "/Users/" not in stored
    assert "/home/" not in stored


def test_readme_states_the_counts_of_the_committed_results(
    pilot: tuple[Selection, HandLabels, Survey],
) -> None:
    _selection, _labels_file, survey = pilot
    section = _readme_section()
    stated = {
        name: int(count)
        for name, count in re.findall(r"^\| `([A-Z_]+)` \| (\d+) \|", section, re.MULTILINE)
    }
    assert stated == {verdict.value: count for verdict, count in survey.summary.verdicts.items()}
    assert set(stated) == {verdict.value for verdict in Verdict}
    statuses = survey.summary.statuses
    assert f"{statuses[Status.SCANNED]} were scanned" in section
    assert f"{statuses[Status.NOT_VERIFIED]} are not verified on Sourcify" in section
    assert f"{statuses[Status.NOT_USABLE]} has verified source the scanner cannot use" in section
    eligible = len(eligible_positions(survey))
    assert f"found {survey.summary.sinks} sinks, {eligible} of them" in section


def test_readme_states_the_agreement_and_names_every_difference(
    pilot: tuple[Selection, HandLabels, Survey],
) -> None:
    _selection, labels, survey = pilot
    agreement = compare(labels, survey)
    section = _readme_section()
    assert f"{agreement.total} of the {labels.eligible} lines were drawn" in section
    assert f"a fixed seed ({labels.seed})" in section
    assert f"The scanner agrees with {agreement.agreed} of the {agreement.total}." in section
    named = re.findall(r"`([A-Za-z0-9_.]+\.sol:\d+)`", section)
    wanted = sorted(
        f"{difference.label.source.rsplit('/', 1)[-1]}:{difference.label.line}"
        for difference in agreement.differences
    )
    assert sorted(named) == wanted
    stated_counts = [int(count) for count in re.findall(r"\((\d+)\) \|", section)]
    assert sum(stated_counts) == len(agreement.differences)
    for difference in agreement.differences:
        assert difference.label.contract in section


def test_command_prints_the_agreement_for_the_committed_files(
    pilot: tuple[Selection, HandLabels, Survey], capsys: pytest.CaptureFixture[str]
) -> None:
    _selection, labels, survey = pilot
    assert main([]) == 0
    assert capsys.readouterr().out == format_agreement(compare(labels, survey)) + "\n"


def test_committed_files_are_plain_json_with_a_final_newline() -> None:
    for path in (SELECTION_PATH, LABELS_PATH, RESULTS_PATH):
        text = path.read_text(encoding="utf-8")
        assert text.endswith("}\n")
        assert isinstance(json.loads(text), dict)
    assert survey_check.SURVEY_DIR == REPO_ROOT / "evals" / "survey"
