"""The check of every survey verdict against a reading of the whole contract (#157)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from evals.survey_check import SECOND_RESULTS_PATH, SurveyCheckError, load_survey
from evals.verdict_check import (
    CORRESPONDING_VERDICT,
    MAX_LINES,
    MAX_NOTE_CHARS,
    MAX_SOURCE_CHARS,
    VERDICT_LABELS_PATH,
    WITHOUT_LINES,
    CheckKind,
    CheckLine,
    Reader,
    ReaderLabel,
    VerdictLabel,
    VerdictLabels,
    compare_verdicts,
    format_verdict_agreement,
    load_verdict_labels,
    main,
)
from pydantic import ValidationError

from deployed.survey import Status, Survey, Verdict, public_source_name


@pytest.fixture(scope="module")
def labels() -> VerdictLabels:
    return load_verdict_labels()


@pytest.fixture(scope="module")
def survey() -> Survey:
    """The second run: the one the labels were first compared with."""
    return load_survey(SECOND_RESULTS_PATH)


@pytest.fixture(scope="module")
def current() -> Survey:
    """The current run, made after the scanner was changed with the comparison known."""
    return load_survey()


@pytest.fixture(scope="module")
def payload() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(VERDICT_LABELS_PATH.read_text(encoding="utf-8"))
    return loaded


def _changed(payload: dict[str, Any], path: list[Any], value: Any) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    target: Any = copy
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return copy


def _without(payload: dict[str, Any], path: list[Any]) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    target: Any = copy
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]
    return copy


def _index(payload: dict[str, Any], rank: int) -> int:
    return next(i for i, label in enumerate(payload["labels"]) if label["rank"] == rank)


# --- The committed labels -------------------------------------------------------------------------


def test_every_scanned_address_has_one_label(
    labels: VerdictLabels, survey: Survey, current: Survey
) -> None:
    assert len(labels.labels) == 43
    for run in (survey, current):
        scanned = {r.rank: r.address for r in run.records if r.status == Status.SCANNED}
        assert {label.rank: label.address for label in labels.labels} == scanned
        for label in labels.labels:
            record = run.records[label.rank - 1]
            assert label.contract == record.contracts[-1].name


def test_label_counts(labels: VerdictLabels) -> None:
    assert Counter(label.expected for label in labels.labels) == {
        ReaderLabel.NO_SIGNATURE_CHECK: 16,
        ReaderLabel.FORWARDED_ONLY: 9,
        ReaderLabel.CONTRACT_SIGNERS_ACCEPTED: 8,
        ReaderLabel.KEY_ONLY_PATH: 7,
        ReaderLabel.SOURCE_MISSING: 3,
    }


def test_readers_differ_on_two_addresses_and_both_are_settled(labels: VerdictLabels) -> None:
    assert labels.readers_agreed == 41
    differing = [label for label in labels.labels if label.reader_a != label.reader_b]
    assert [label.contract for label in differing] == ["GPv2Settlement", "Angstrom"]
    for label in differing:
        assert label.expected == ReaderLabel.KEY_ONLY_PATH
        assert "rule 3 as written" in label.settled
        assert "not that contract accounts are shut out" in label.settled
    assert all(not label.settled for label in labels.labels if label not in differing)


def test_file_says_who_read_and_what_each_had_seen(labels: VerdictLabels) -> None:
    first, second = labels.readers
    for reader in (first, second):
        assert "AI model" in reader.who
        assert "Not the scanner" in reader.saw
    assert "had seen" not in labels.settler.who
    assert "the scanner's published verdicts" in labels.settler.saw


def test_question_names_every_label_in_order_of_precedence(labels: VerdictLabels) -> None:
    places = [labels.question.index(f"`{label.value}`") for label in ReaderLabel]
    assert places == sorted(places)
    for rule in range(1, 7):
        assert f"\n{rule}. " in labels.question
    assert "fixed before any contract was read" in labels.question


def test_lines_name_published_sources_and_no_local_path(payload: dict[str, Any]) -> None:
    stored = VERDICT_LABELS_PATH.read_text(encoding="utf-8")
    assert "/Users/" not in stored
    assert "/home/" not in stored
    assert "/private/" not in stored
    for label in payload["labels"]:
        for line in label["lines"]:
            assert public_source_name(line["source"]) == line["source"]


def test_line_a_label_rests_on_that_the_scanner_also_reports_has_its_source_name(
    labels: VerdictLabels, survey: Survey
) -> None:
    """The lines are named as the survey names sources, so the two can be set side by side."""
    shared = 0
    for label in labels.labels:
        record = survey.records[label.rank - 1]
        reported = {(s.source, s.line) for c in record.contracts for s in c.sinks}
        shared += sum(1 for line in label.lines if (line.source, line.line) in reported)
    assert shared >= 20


# --- The comparison -------------------------------------------------------------------------------


def test_comparison_of_the_run_the_labels_were_first_compared_with(
    labels: VerdictLabels, survey: Survey
) -> None:
    agreement = compare_verdicts(labels, survey)
    assert (agreement.total, agreement.agreed) == (43, 33)
    assert (agreement.answered, agreement.answered_agreed) == (37, 28)
    assert [(d.label.rank, d.label.expected, d.found) for d in agreement.differences] == [
        (3, ReaderLabel.FORWARDED_ONLY, Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (4, ReaderLabel.FORWARDED_ONLY, Verdict.NO_SIGNATURE_CHECK),
        (5, ReaderLabel.SOURCE_MISSING, Verdict.NO_SIGNATURE_CHECK),
        (14, ReaderLabel.KEY_ONLY_PATH, Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (17, ReaderLabel.FORWARDED_ONLY, Verdict.NO_SIGNATURE_CHECK),
        (18, ReaderLabel.KEY_ONLY_PATH, Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (25, ReaderLabel.FORWARDED_ONLY, Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (26, ReaderLabel.FORWARDED_ONLY, Verdict.NO_SIGNATURE_CHECK),
        (30, ReaderLabel.FORWARDED_ONLY, Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (47, ReaderLabel.KEY_ONLY_PATH, Verdict.UNDETERMINED),
    ]


def test_current_run_differs_from_that_comparison_at_six_addresses(
    labels: VerdictLabels, survey: Survey, current: Survey
) -> None:
    """The scanner was changed for rank 18, the EntryPoints and a forwarding fallback (#173).

    The last change made one verdict agree (rank 5) and one stop agreeing (rank 37).
    """
    before, after = compare_verdicts(labels, survey), compare_verdicts(labels, current)
    assert (after.total, after.agreed) == (43, 37)
    assert (after.answered, after.answered_agreed) == (32, 28)
    then = [(d.label.rank, d.label.contract, d.found) for d in before.differences]
    now = [(d.label.rank, d.label.contract, d.found) for d in after.differences]
    assert [difference for difference in then if difference not in now] == [
        (4, "EntryPoint", Verdict.NO_SIGNATURE_CHECK),
        (5, "OwnedProxy", Verdict.NO_SIGNATURE_CHECK),
        (17, "EntryPoint", Verdict.NO_SIGNATURE_CHECK),
        (18, "PrioUpdateRegistry", Verdict.CONTRACT_SIGNERS_ACCEPTED),
        (26, "EntryPoint", Verdict.NO_SIGNATURE_CHECK),
    ]
    assert [difference for difference in now if difference not in then] == [
        (37, "Bot", Verdict.UNDETERMINED)
    ]
    (proxy,) = [label for label in labels.labels if label.rank == 5]
    assert proxy.expected == ReaderLabel.SOURCE_MISSING
    (bot,) = [label for label in labels.labels if label.rank == 37]
    assert bot.expected == ReaderLabel.NO_SIGNATURE_CHECK
    # The readers' own note on rank 37 says what the scanner now says: that code was not read.
    assert "whose source is not in the folder" in bot.note
    assert "could not be read" in bot.note
    for rank in (5, 37):
        assert current.records[rank - 1].verdict == Verdict.UNDETERMINED
        assert current.records[rank - 1].code_not_scanned is True
        assert current.records[rank - 1].unscanned == []
    assert current.records[17].verdict == Verdict.KEY_ONLY_PATH
    for rank in (4, 17, 26):
        assert current.records[rank - 1].verdict == Verdict.UNDETERMINED
        (label,) = [label for label in labels.labels if label.rank == rank]
        assert label.expected == ReaderLabel.FORWARDED_ONLY
    moved = [
        earlier.rank
        for earlier, later in zip(survey.records, current.records, strict=True)
        if earlier.verdict != later.verdict
    ]
    assert moved == [4, 5, 17, 18, 26, 37]


def test_every_label_has_one_corresponding_verdict() -> None:
    assert set(CORRESPONDING_VERDICT) == set(ReaderLabel)
    assert CORRESPONDING_VERDICT[ReaderLabel.FORWARDED_ONLY] == Verdict.UNDETERMINED
    assert CORRESPONDING_VERDICT[ReaderLabel.SOURCE_MISSING] == Verdict.UNDETERMINED
    for label in ReaderLabel:
        if label not in (ReaderLabel.FORWARDED_ONLY, ReaderLabel.SOURCE_MISSING):
            assert CORRESPONDING_VERDICT[label].value == label.value
    assert Verdict.NOT_SCANNED not in CORRESPONDING_VERDICT.values()
    assert {ReaderLabel.NO_SIGNATURE_CHECK, ReaderLabel.SOURCE_MISSING} == WITHOUT_LINES


def _with_verdict(survey: Survey, rank: int, verdict: Verdict) -> Survey:
    """``survey`` with another verdict at ``rank``; the totals are left as they were."""
    records = list(survey.records)
    records[rank - 1] = records[rank - 1].model_copy(update={"verdict": verdict})
    return survey.model_copy(update={"records": records})


@pytest.mark.parametrize(
    ("rank", "verdict", "agreed", "answered", "answered_agreed"),
    [
        (1, Verdict.CONTRACT_SIGNERS_ACCEPTED, 32, 37, 27),
        (1, Verdict.UNDETERMINED, 32, 36, 27),
        (3, Verdict.UNDETERMINED, 34, 36, 28),
        (3, Verdict.KEY_ONLY_PATH, 33, 37, 28),
        (5, Verdict.UNDETERMINED, 34, 36, 28),
        (18, Verdict.KEY_ONLY_PATH, 34, 37, 29),
        (47, Verdict.KEY_ONLY_PATH, 34, 38, 29),
        (47, Verdict.NO_SIGNATURE_CHECK, 33, 38, 28),
    ],
)
def test_comparison_follows_the_verdict(
    labels: VerdictLabels,
    survey: Survey,
    rank: int,
    verdict: Verdict,
    agreed: int,
    answered: int,
    answered_agreed: int,
) -> None:
    agreement = compare_verdicts(labels, _with_verdict(survey, rank, verdict))
    assert (agreement.agreed, agreement.answered, agreement.answered_agreed) == (
        agreed,
        answered,
        answered_agreed,
    )
    assert agreement.total == 43
    assert agreement.agreed + len(agreement.differences) == agreement.total


def test_labels_for_other_addresses_cannot_be_compared(
    labels: VerdictLabels, survey: Survey
) -> None:
    fewer = labels.model_copy(update={"labels": labels.labels[1:]})
    with pytest.raises(SurveyCheckError, match="not for the scanned addresses of this survey"):
        compare_verdicts(fewer, survey)
    moved = labels.labels[0].model_copy(update={"address": "0x" + "ab" * 20})
    other = labels.model_copy(update={"labels": [moved, *labels.labels[1:]]})
    with pytest.raises(SurveyCheckError, match="not for the scanned addresses of this survey"):
        compare_verdicts(other, survey)
    unscanned = labels.labels[0].model_copy(
        update={"rank": 9, "address": survey.records[8].address}
    )
    extra = labels.model_copy(update={"labels": [*labels.labels, unscanned]})
    with pytest.raises(SurveyCheckError, match="not for the scanned addresses of this survey"):
        compare_verdicts(extra, survey)


def test_comparison_is_printed_with_every_difference(
    labels: VerdictLabels, survey: Survey, current: Survey, capsys: pytest.CaptureFixture[str]
) -> None:
    text = format_verdict_agreement(labels, compare_verdicts(labels, survey))
    lines = text.splitlines()
    assert lines[:3] == [
        "Verdicts checked by reading: 33 of 43 agree",
        "  where the scanner gave a verdict: 28 of 37",
        "  the two readers agreed on 41 of 43",
    ]
    assert len(lines) == 13
    assert "  rank 5 OwnedProxy: read SOURCE_MISSING, scanner NO_SIGNATURE_CHECK" in lines
    now = format_verdict_agreement(labels, compare_verdicts(labels, current))
    assert now.splitlines()[:2] == [
        "Verdicts checked by reading: 37 of 43 agree",
        "  where the scanner gave a verdict: 28 of 32",
    ]
    assert len(now.splitlines()) == 9
    assert "  rank 5 OwnedProxy" not in now
    assert "  rank 37 Bot: read NO_SIGNATURE_CHECK, scanner UNDETERMINED" in now.splitlines()
    assert main([]) == 0
    assert capsys.readouterr().out == (
        f"Second run, the run the labels were first compared with\n{text}\nCurrent run\n{now}\n"
    )


# --- The schema of the labels file ----------------------------------------------------------------


def test_labels_round_trip_through_json(labels: VerdictLabels) -> None:
    assert VerdictLabels.model_validate_json(labels.model_dump_json()) == labels
    assert VERDICT_LABELS_PATH.read_text(encoding="utf-8") == (
        labels.model_dump_json(indent=2) + "\n"
    )


@pytest.mark.parametrize(
    "path",
    [
        ["extra"],
        ["readers", 0, "extra"],
        ["settler", "extra"],
        ["labels", 0, "extra"],
        ["labels", 1, "lines", 0, "extra"],
    ],
)
def test_unknown_field_is_refused(payload: dict[str, Any], path: list[Any]) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        VerdictLabels.model_validate(_changed(payload, path, 1))


@pytest.mark.parametrize(
    "path",
    [
        *[[field] for field in sorted(VerdictLabels.model_fields)],
        *[["readers", 0, field] for field in sorted(Reader.model_fields)],
        *[["settler", field] for field in sorted(Reader.model_fields)],
        *[
            ["labels", 0, field]
            for field in sorted(VerdictLabel.model_fields)
            if field not in ("settled", "lines")
        ],
        *[["labels", 1, "lines", 0, field] for field in sorted(CheckLine.model_fields)],
    ],
)
def test_every_field_is_required(payload: dict[str, Any], path: list[Any]) -> None:
    with pytest.raises(ValidationError, match="Field required"):
        VerdictLabels.model_validate(_without(payload, path))


def test_settled_and_lines_can_be_left_out(payload: dict[str, Any]) -> None:
    assert payload["labels"][0]["lines"] == []
    assert payload["labels"][0]["settled"] == ""
    trimmed = _without(_without(payload, ["labels", 0, "lines"]), ["labels", 0, "settled"])
    assert VerdictLabels.model_validate(trimmed) == VerdictLabels.model_validate(payload)


LONG = "n" * (MAX_NOTE_CHARS + 1)


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (["question"], "", "at least 1 character"),
        (["readers"], [], "at least 2 items"),
        (["readers", 0, "who"], "", "at least 1 character"),
        (["readers", 0, "who"], LONG, "at most"),
        (["readers", 1, "saw"], "", "at least 1 character"),
        (["readers", 1, "saw"], LONG, "at most"),
        (["settler", "who"], "", "at least 1 character"),
        (["settler", "saw"], "", "at least 1 character"),
        (["labels"], [], "at least 1 item"),
        (["labels", 0, "rank"], 0, "greater than or equal to 1"),
        (["labels", 0, "rank"], -1, "greater than or equal to 1"),
        (["labels", 0, "rank"], 2, "in rank order, each rank once"),
        (["labels", 0, "rank"], 99, "in rank order, each rank once"),
        (["labels", 0, "address"], "0x" + "AB" * 20, "String should match pattern"),
        (["labels", 0, "address"], "0x" + "ab" * 19, "String should match pattern"),
        (["labels", 0, "address"], "0x" + "ab" * 20 + "\n", "String should match pattern"),
        (["labels", 0, "contract"], "", "String should match pattern"),
        (["labels", 0, "contract"], "Two Words", "String should match pattern"),
        (["labels", 0, "contract"], "<b>", "String should match pattern"),
        (["labels", 0, "contract"], "x" * 257, "String should match pattern"),
        (["labels", 0, "contract"], "Name\n", "String should match pattern"),
        (["labels", 0, "expected"], "MAYBE", "Input should be"),
        (["labels", 0, "expected"], "UNDETERMINED", "Input should be"),
        (["labels", 0, "expected"], "SOURCE_MISSING", "the answer both readers gave"),
        (["labels", 0, "reader_a"], "MAYBE", "Input should be"),
        (["labels", 0, "reader_a"], "SOURCE_MISSING", "must be settled"),
        (["labels", 0, "reader_b"], "MAYBE", "Input should be"),
        (["labels", 0, "reader_b"], "KEY_ONLY_PATH", "must be settled"),
        (["labels", 0, "settled"], "Nothing to settle.", "leave nothing to settle"),
        (["labels", 0, "settled"], None, "Input should be a valid string"),
        (["labels", 0, "note"], "", "at least 1 character"),
        (["labels", 0, "note"], LONG, "at most"),
        (["labels", 0, "note"], "bell\x07", "text must be printable"),
        (["labels", 0, "note"], "two\nlines", "text must be printable"),
        (["labels", 0, "lines"], [{"source": "a.sol", "line": 1, "kind": "KEY_ONLY"}], "absence"),
        (["labels", 1, "lines"], [], "absence of a check"),
        (["labels", 1, "lines", 0, "line"], 0, "greater than or equal to 1"),
        (["labels", 1, "lines", 0, "line"], -3, "greater than or equal to 1"),
        (["labels", 1, "lines", 0, "source"], "", "at least 1 character"),
        (["labels", 1, "lines", 0, "source"], "s" * (MAX_SOURCE_CHARS + 1), "at most"),
        (["labels", 1, "lines", 0, "source"], "a\x1b[31m.sol", "source must be printable"),
        (["labels", 1, "lines", 0, "source"], "zzz.sol", "lines must be in order, each once"),
        (["labels", 1, "lines", 0, "kind"], "MAYBE", "Input should be"),
        (["labels", 1, "lines", 0, "kind"], "KEY_OR_CONTRACT", "Input should be"),
    ],
)
def test_labels_that_break_a_rule_are_refused(
    payload: dict[str, Any], path: list[Any], value: Any, message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        VerdictLabels.model_validate(_changed(payload, path, value))


def test_rows_the_cases_above_rely_on(payload: dict[str, Any]) -> None:
    first, second = payload["labels"][0], payload["labels"][1]
    assert (first["rank"], first["expected"], first["lines"]) == (1, "NO_SIGNATURE_CHECK", [])
    assert second["rank"] == 2
    assert len(second["lines"]) == 2
    assert second["lines"][0]["source"] < "zzz.sol"


def test_three_readers_are_refused(payload: dict[str, Any]) -> None:
    readers = [*payload["readers"], payload["readers"][0]]
    with pytest.raises(ValidationError, match="at most 2 items"):
        VerdictLabels.model_validate(_changed(payload, ["readers"], readers))


def test_more_lines_than_the_limit_are_refused(payload: dict[str, Any]) -> None:
    lines = [{"source": "a.sol", "line": n, "kind": "EITHER"} for n in range(1, MAX_LINES + 2)]
    VerdictLabels.model_validate(_changed(payload, ["labels", 1, "lines"], lines[:MAX_LINES]))
    with pytest.raises(ValidationError, match="at most"):
        VerdictLabels.model_validate(_changed(payload, ["labels", 1, "lines"], lines))


def test_line_named_twice_is_refused(payload: dict[str, Any]) -> None:
    line = payload["labels"][1]["lines"][0]
    with pytest.raises(ValidationError, match="lines must be in order, each once"):
        VerdictLabels.model_validate(_changed(payload, ["labels", 1, "lines"], [line, line]))


def test_lines_out_of_order_are_refused(payload: dict[str, Any]) -> None:
    first, second = payload["labels"][1]["lines"]
    with pytest.raises(ValidationError, match="lines must be in order, each once"):
        VerdictLabels.model_validate(_changed(payload, ["labels", 1, "lines"], [second, first]))
    same_source = [dict(first, line=9), dict(first, line=3)]
    with pytest.raises(ValidationError, match="lines must be in order, each once"):
        VerdictLabels.model_validate(_changed(payload, ["labels", 1, "lines"], same_source))
    VerdictLabels.model_validate(_changed(payload, ["labels", 1, "lines"], same_source[::-1]))


def test_address_labelled_twice_is_refused(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="an address is labelled twice"):
        VerdictLabels.model_validate(
            _changed(payload, ["labels", 1, "address"], payload["labels"][0]["address"])
        )


def test_settled_label_must_be_one_of_the_two_answers(payload: dict[str, Any]) -> None:
    index = _index(payload, 14)
    label = payload["labels"][index]
    assert (label["reader_a"], label["reader_b"]) == ("KEY_ONLY_PATH", "CONTRACT_SIGNERS_ACCEPTED")
    with pytest.raises(ValidationError, match="must be one of the readers' answers"):
        VerdictLabels.model_validate(
            _changed(payload, ["labels", index, "expected"], "FORWARDED_ONLY")
        )
    with pytest.raises(ValidationError, match="must be settled"):
        VerdictLabels.model_validate(_changed(payload, ["labels", index, "settled"], ""))
    with pytest.raises(ValidationError, match="at most"):
        VerdictLabels.model_validate(_changed(payload, ["labels", index, "settled"], LONG))
    with pytest.raises(ValidationError, match="text must be printable"):
        VerdictLabels.model_validate(_changed(payload, ["labels", index, "settled"], "a\x00b"))
    other = VerdictLabels.model_validate(
        _changed(payload, ["labels", index, "expected"], "CONTRACT_SIGNERS_ACCEPTED")
    )
    assert other.labels[index].expected == ReaderLabel.CONTRACT_SIGNERS_ACCEPTED


def test_check_kinds_are_the_four_a_reader_can_give() -> None:
    assert [kind.value for kind in CheckKind] == ["KEY_ONLY", "CONTRACT", "EITHER", "FORWARDED"]


# --- Reading the file -----------------------------------------------------------------------------


def test_missing_labels_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(SurveyCheckError, match="verdict labels not found"):
        load_verdict_labels(tmp_path / "verdict_labels.json")


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", "null", '{"labels": []}'])
def test_file_that_is_not_a_labels_file_is_reported(tmp_path: Path, text: str) -> None:
    path = tmp_path / "verdict_labels.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SurveyCheckError, match="invalid verdict labels"):
        load_verdict_labels(path)
