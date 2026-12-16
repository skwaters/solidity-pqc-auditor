"""The Survey page: its data file, the schema of that file, and the page that reads it.

The page shows the fifth run (#175). Both checks by reading were made on the second run.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from evals.survey_check import (
    FIRST_LABELS_PATH,
    FIRST_RESULTS_PATH,
    FOURTH_RESULTS_PATH,
    LABELS_PATH,
    RESULTS_PATH,
    SECOND_RESULTS_PATH,
    THIRD_RESULTS_PATH,
    HandLabels,
    SurveyCheckError,
    compare,
    eligible_positions,
    load_labels,
    load_survey,
)
from evals.verdict_check import (
    CORRESPONDING_VERDICT,
    VERDICT_LABELS_PATH,
    ReaderLabel,
    VerdictLabels,
    compare_verdicts,
    load_verdict_labels,
)
from evals.website_survey import (
    DEFAULT_OUTPUT,
    MAX_NAME_CHARS,
    AnswerCount,
    CheckDifference,
    FirstRun,
    KeyOnlyCounts,
    ReadingCheck,
    SecondRun,
    SelectionFacts,
    SurveyRow,
    VerdictCheck,
    VerdictCount,
    VerdictDifferenceRow,
    VerdictTally,
    WebsiteSurvey,
    WebsiteSurveyError,
    _row,
    build_committed_website_survey,
    build_website_survey,
    display_name,
    interval_low_percent,
    load_website_survey,
    main,
    render_website_survey,
    write_website_survey,
)
from pydantic import ValidationError

from deployed.survey import (
    ACCEPTING,
    UNSETTLED,
    KeyOnlyScope,
    Status,
    Survey,
    SurveyedContract,
    UnscannedImplementation,
    Verdict,
    code_not_scanned,
    key_only_scope,
    verdict_of,
)
from schemas.audit_schema import SignerSupport

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
README = REPO_ROOT / "README.md"
REGENERATE = "run: python evals/website_survey.py"


@pytest.fixture(scope="module")
def published() -> WebsiteSurvey:
    return load_website_survey()


@pytest.fixture(scope="module")
def payload() -> dict[str, Any]:
    """The published file as plain data, for tests that break one rule at a time."""
    loaded: dict[str, Any] = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    return loaded


def _changed(payload: dict[str, Any], path: list[Any], value: Any) -> dict[str, Any]:
    """A deep copy of ``payload`` with the value at ``path`` replaced."""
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


# --- The published file is in step with the committed survey --------------------------------------


def test_published_file_is_what_the_committed_survey_gives(published: WebsiteSurvey) -> None:
    fresh = build_committed_website_survey()
    assert published == fresh, REGENERATE
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_website_survey(fresh), REGENERATE


def test_published_file_is_out_of_step_when_the_results_change() -> None:
    """The check above can fail: another answer in the results gives another file."""
    results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    record = next(record for record in results["records"] if record["contracts"])
    record["contracts"][0]["name"] = "Renamed"
    changed = build_website_survey(
        Survey.model_validate(results),
        load_labels(),
        load_survey(SECOND_RESULTS_PATH),
        load_survey(FIRST_RESULTS_PATH),
        load_labels(FIRST_LABELS_PATH),
        load_verdict_labels(),
    )
    assert changed != load_website_survey()


def test_figures_are_those_of_the_committed_results(published: WebsiteSurvey) -> None:
    survey, labels = load_survey(), load_labels()
    second = load_survey(SECOND_RESULTS_PATH)
    first_survey, first_labels = load_survey(FIRST_RESULTS_PATH), load_labels(FIRST_LABELS_PATH)
    summary = survey.summary
    assert published.scanned == summary.statuses[Status.SCANNED]
    assert published.not_verified == summary.statuses[Status.NOT_VERIFIED]
    assert published.not_usable == summary.statuses[Status.NOT_USABLE]
    assert published.sinks == summary.sinks
    assert published.signer_lines == len(eligible_positions(survey))
    assert published.unreached_lines == summary.signer_answers[SignerSupport.NOT_REACHED]
    assert {count.verdict: count.addresses for count in published.verdicts} == summary.verdicts
    agreement = compare(labels, second)
    check = published.check
    assert (check.labelled, check.agreed) == (agreement.total, agreement.agreed) == (25, 24)
    assert check.agreed_now == compare(labels, survey).agreed == 25
    assert (check.seed, check.drawn_from, check.left_out) == (
        labels.seed,
        labels.eligible,
        labels.left_out,
    )
    assert labels.second_reader is not None
    assert check.second_reader_agreed == labels.second_reader.agreed
    assert [(d.contract, d.line_ref, d.expected, d.found) for d in check.differences] == [
        (
            d.label.contract,
            f"{d.label.source.rsplit('/', 1)[-1]}:{d.label.line}",
            d.label.expected,
            d.found,
        )
        for d in agreement.differences
    ]
    first = published.first_run
    assert first.agreed == compare(first_labels, first_survey).agreed
    assert first.agreed_after_fix == compare(first_labels, second).agreed == 23
    assert first.agreed_now == compare(first_labels, survey).agreed == 25
    assert first.labelled == len(first_labels.labels)
    assert {count.verdict: count.addresses for count in first.verdicts} == (
        first_survey.summary.verdicts
    )
    assert first.verdicts_changed == 4
    earlier = published.second_run
    assert {count.verdict: count.addresses for count in earlier.verdicts} == second.summary.verdicts
    assert earlier.verdicts_changed == 6
    assert earlier.signer_lines == len(eligible_positions(second)) == 166
    assert check.drawn_from + check.left_out == earlier.signer_lines
    assert published.signer_lines - earlier.signer_lines == 9
    assert {count.verdict: count.addresses for count in published.verdicts} != (
        second.summary.verdicts
    )


def test_file_built_with_the_second_run_as_the_current_one_holds_what_was_found_then() -> None:
    """What the page showed on the second run: the same builder, given the second run twice."""
    second = load_survey(SECOND_RESULTS_PATH)
    built = build_website_survey(
        second,
        load_labels(),
        second,
        load_survey(FIRST_RESULTS_PATH),
        load_labels(FIRST_LABELS_PATH),
        load_verdict_labels(),
    )
    published = load_website_survey()
    assert built.check.model_dump(exclude={"agreed_now"}) == published.check.model_dump(
        exclude={"agreed_now"}
    )
    assert (built.check.agreed_now, built.check.agreed) == (24, 24)
    assert built.first_run.agreed_now == built.first_run.agreed_after_fix == 23
    assert built.second_run.verdicts_changed == 0
    assert built.second_run == published.second_run.model_copy(update={"verdicts_changed": 0})
    made = built.verdict_check
    assert built.verdict_check.when_made == published.verdict_check.when_made
    assert made.when_made == VerdictTally(
        agreed=made.agreed, answered=made.answered, answered_agreed=made.answered_agreed
    )
    assert sum(row.differing for row in built.rows) == 3
    assert {row.rank: row.differing for row in built.rows if row.differing} == {18: 2, 30: 1}
    assert len(made.differences) == len(published.verdict_check.differences) + 4
    assert built.signer_lines == built.second_run.signer_lines


@pytest.mark.parametrize("which", ["second", "first"])
@pytest.mark.parametrize("change", ["shorter", "reordered"])
def test_runs_of_other_addresses_are_refused(which: str, change: str) -> None:
    runs = {"second": load_survey(SECOND_RESULTS_PATH), "first": load_survey(FIRST_RESULTS_PATH)}
    records = runs[which].records
    changed = records[:-1] if change == "shorter" else [records[1], records[0], *records[2:]]
    runs[which] = runs[which].model_copy(update={"records": changed})
    with pytest.raises(SurveyCheckError, match="the runs are not of the same addresses"):
        build_website_survey(
            load_survey(),
            load_labels(),
            runs["second"],
            runs["first"],
            load_labels(FIRST_LABELS_PATH),
            load_verdict_labels(),
        )


def test_each_row_is_its_record(published: WebsiteSurvey) -> None:
    survey = load_survey()
    assert len(published.rows) == len(survey.records) == published.selection.addresses
    for row, record in zip(published.rows, survey.records, strict=True):
        assert (row.rank, row.address, row.transactions) == (
            record.rank,
            record.address,
            record.transactions,
        )
        assert (row.status, row.verdict) == (record.status, record.verdict)
        assert row.name == (record.contracts[-1].name if record.contracts else "")
        assert row.behind_proxy is (len(record.contracts) > 1)
        assert row.unscanned_implementations == len(record.unscanned)
        sinks = [sink for contract in record.contracts for sink in contract.sinks]
        assert sum(count.lines for count in row.answers) == len(sinks)
        for count in row.answers:
            assert count.lines == sum(1 for sink in sinks if sink.signer_support == count.answer)


def test_row_counts_the_sinks_of_a_proxy_and_of_what_is_behind_it() -> None:
    """No committed proxy holds a sink of its own, so one is put together here."""
    record = next(
        record
        for record in load_survey().records
        if len(record.contracts) == 1 and record.contracts[0].sinks
    )
    (contract,) = record.contracts
    behind = contract.model_copy(update={"name": "Behind", "sinks": contract.sinks[:1]})
    read = ReaderLabel(record.verdict.value)
    row = _row(record.model_copy(update={"contracts": [contract, behind]}), 0, 0, read)
    assert row.name == "Behind"
    assert row.behind_proxy is True
    assert sum(count.lines for count in row.answers) == len(contract.sinks) + 1
    alone = _row(record, 0, 0, read)
    assert (row.read, row.reading_agrees) == (read, True)
    differing = _row(record, 0, 0, ReaderLabel.SOURCE_MISSING)
    assert (differing.read, differing.reading_agrees) == (ReaderLabel.SOURCE_MISSING, False)
    assert (alone.name, alone.behind_proxy) == (contract.name, False)
    assert sum(count.lines for count in alone.answers) == len(contract.sinks)


def test_rows_count_the_lines_checked_by_reading_in_both_runs(published: WebsiteSurvey) -> None:
    survey = load_survey()
    labels, first_labels = load_labels(), load_labels(FIRST_LABELS_PATH)
    checked = {row.rank: (row.checked, row.differing) for row in published.rows}
    for rank in checked:
        both = [label for label in (*labels.labels, *first_labels.labels) if label.rank == rank]
        differing = [
            difference
            for agreement in (compare(labels, survey), compare(first_labels, survey))
            for difference in agreement.differences
            if difference.label.rank == rank
        ]
        assert checked[rank] == (len(both), len(differing))
    assert sum(count for count, _differing in checked.values()) == 50
    assert sum(differing for _count, differing in checked.values()) == 0


def test_verdict_check_is_the_comparison_of_the_committed_labels(
    published: WebsiteSurvey,
) -> None:
    labels, survey = load_verdict_labels(), load_survey()
    agreement = compare_verdicts(labels, survey)
    check = published.verdict_check
    assert (check.labelled, check.agreed) == (agreement.total, agreement.agreed)
    assert (check.answered, check.answered_agreed) == (
        agreement.answered,
        agreement.answered_agreed,
    )
    assert check.readers_agreed == labels.readers_agreed
    assert (check.agreed, check.answered, check.answered_agreed) == (37, 32, 28)
    made = compare_verdicts(labels, load_survey(SECOND_RESULTS_PATH))
    assert check.when_made == VerdictTally(
        agreed=made.agreed, answered=made.answered, answered_agreed=made.answered_agreed
    )
    assert check.when_made == VerdictTally(agreed=33, answered=37, answered_agreed=28)
    assert [(d.rank, d.contract, d.read, d.found) for d in check.differences] == [
        (d.label.rank, d.label.contract, d.label.expected, d.found) for d in agreement.differences
    ]
    assert len(check.differences) == 6
    assert not {"PrioUpdateRegistry", "EntryPoint"} & {d.contract for d in check.differences}
    read = {label.rank: label.expected for label in labels.labels}
    for row in published.rows:
        assert row.read == read.get(row.rank)
        if row.read is None:
            assert row.reading_agrees is None
        else:
            assert row.reading_agrees is (CORRESPONDING_VERDICT[row.read] == row.verdict)
    assert check.labelled == published.scanned


def test_published_file_is_out_of_step_when_a_verdict_label_changes() -> None:
    labels = json.loads(VERDICT_LABELS_PATH.read_text(encoding="utf-8"))
    first = labels["labels"][0]
    assert first["expected"] == "NO_SIGNATURE_CHECK"
    first["expected"] = first["reader_a"] = first["reader_b"] = "SOURCE_MISSING"
    changed = build_website_survey(
        load_survey(),
        load_labels(),
        load_survey(SECOND_RESULTS_PATH),
        load_survey(FIRST_RESULTS_PATH),
        load_labels(FIRST_LABELS_PATH),
        VerdictLabels.model_validate(labels),
    )
    assert changed != load_website_survey()
    assert changed.verdict_check.agreed == load_website_survey().verdict_check.agreed - 1
    assert changed.verdict_check.when_made.agreed == 32
    assert changed.verdict_check.differences[0].rank == 1


def test_selection_facts_are_those_of_the_committed_selection(published: WebsiteSurvey) -> None:
    selection = load_survey().selection
    facts = published.selection
    assert facts == SelectionFacts(
        chain_id=selection.chain_id,
        first_block=selection.first_block,
        last_block=selection.last_block,
        step=selection.step,
        blocks_sampled=selection.blocks_sampled,
        transactions_counted=selection.transactions_counted,
        addresses=len(selection.entries),
        skipped_without_code=selection.skipped_without_code,
        skipped_delegations=selection.skipped_delegations,
    )


def test_published_file_holds_no_local_path_and_no_source_text(payload: dict[str, Any]) -> None:
    stored = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    assert "/Users/" not in stored
    assert "/home/" not in stored
    assert stored.endswith("}\n")
    assert set(payload) == set(WebsiteSurvey.model_fields)
    assert set(payload["rows"][0]) == set(SurveyRow.model_fields)


# --- The figures on the page are the figures in the README ----------------------------------------


def _readme_current_part() -> str:
    readme = README.read_text(encoding="utf-8")
    start = readme.index("### Pilot survey of deployed contracts")
    return readme[start : readme.index("**Check of verdicts.**", start)]


def _readme_verdict_part() -> str:
    readme = README.read_text(encoding="utf-8")
    start = readme.index("**Check of verdicts.**")
    return readme[start : readme.index("**Earlier runs.**", start)]


def _readme_earlier_part() -> str:
    readme = README.read_text(encoding="utf-8")
    start = readme.index("**Earlier runs.**")
    return readme[start : readme.index("**Related work.**", start)]


def test_page_figures_equal_the_readme(published: WebsiteSurvey) -> None:
    part = _readme_current_part()
    stated = {
        name: int(count)
        for name, count in re.findall(r"^\| `([A-Z_]+)` \| (\d+) \|", part, re.MULTILINE)
    }
    assert stated == {count.verdict.value: count.addresses for count in published.verdicts}
    check = published.check
    assert f"The scanner agreed with {check.agreed} of the {check.labelled}." in part
    now = f"The third, the fourth and the fifth run agree with {check.agreed_now} of the same"
    assert f"{now} {check.labelled}." in part
    added = published.signer_lines - published.second_run.signer_lines
    assert f"The {added} lines the fourth run added were found after the sample was drawn" in part
    assert f"{check.labelled} of the {check.drawn_from} lines the first run had not" in part
    assert f"runs from {check.interval_low_percent}% to nearly 100%" in part
    assert f"{published.scanned} were scanned" in part
    assert f"found {published.sinks} sinks, {published.signer_lines} of them" in part
    assert f"{published.unreached_lines} of the {published.signer_lines} are in code" in part
    for difference in check.differences:
        assert f"`{difference.line_ref}`" in part
    reader = f"gave the same answer for {check.second_reader_agreed} of the {check.labelled} lines"
    assert reader in part


def test_page_figures_for_the_verdicts_equal_the_readme(published: WebsiteSurvey) -> None:
    part = _readme_verdict_part()
    check = published.verdict_check
    assert f"each of the {check.labelled} scanned addresses" in part
    now = f"In the fifth run the verdict agrees with the reading for {check.agreed} of the"
    assert f"{now} {check.labelled} addresses, as in the fourth" in part
    fourth = compare_verdicts(load_verdict_labels(), load_survey(FOURTH_RESULTS_PATH))
    assert fourth.agreed == check.agreed
    assert "OwnedProxy now agrees and the Bot at rank 37 no longer does." in part
    assert f"Of the {check.answered} where the scanner gave a verdict" in part
    assert f"`UNDETERMINED`, {check.answered_agreed} agree." in part
    assert f"The {len(check.differences)} that differ:" in part
    assert len(check.differences) == 6
    assert "And six verdicts do not agree with a reading of the contract" in _readme_current_part()
    made = check.when_made
    assert "The labels were first compared with the second run." in part
    then = f"agreed with the reading for {made.agreed} of the {check.labelled} addresses"
    assert f"{then}, and for {made.answered_agreed} of the {made.answered} where" in part
    assert "One of the ten differences was PrioUpdateRegistry" in part
    assert check.labelled - made.agreed == 10
    assert "Three more were the ERC-4337 EntryPoints at ranks 4, 17 and 26" in part
    assert "added in #165 before the fourth run, which puts them under `UNDETERMINED`" in part
    assert "A fifth was OwnedProxy, a proxy that keeps its implementation in a storage" in part
    assert "Since #173 it sees a fallback function that hands calls to other code" in part
    assert (
        "None of these gains is a measurement, because each fix was made with the readers' "
        "answers known."
    ) in part
    assert "Neither gain is a measurement" not in part
    stated = [int(count) for count in re.findall(r"\((\d+)\) \|", part)]
    assert sum(stated) == len(check.differences)
    table = part[part.index("| Cause |") : part.index("The readers agreed with each other")]
    for difference in check.differences:
        assert difference.contract in table
    # The table names no contract whose verdict agrees, such as one fixed since.
    named = {
        name
        for cell in re.findall(r"^\|[^|]+\(\d+\) \| ([^|]+) \|$", table, re.MULTILINE)
        for name in re.findall(r"\b[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*\b", cell)
    }
    assert named == {difference.contract for difference in check.differences}
    for rank in re.findall(r"ranks? ([\d, and]+)", table):
        for number in re.findall(r"\d+", rank):
            assert int(number) in {difference.rank for difference in check.differences}
    agreed = f"agreed with each other on {check.readers_agreed} of the {check.labelled}"
    assert agreed in part
    assert "nobody independent has checked the labels" in part
    # The line check no longer says that no verdict was read, on the page or in the README.
    assert "Whole verdicts are checked under **Check of verdicts** below." in _readme_current_part()
    for text in (README.read_text(encoding="utf-8"), _page()):
        assert "No verdict of a whole contract was checked" not in text


def test_page_figures_for_the_earlier_runs_equal_the_readme(published: WebsiteSurvey) -> None:
    part = _readme_earlier_part()
    first, second = published.first_run, published.second_run
    for run, opening in (
        (first, "The first run (`evals/survey/first_run/`) counted "),
        (second, "The second run (`evals/survey/second_run/`) counted "),
    ):
        counts = [f"`{count.verdict.value}` {count.addresses}" for count in run.verdicts]
        assert f"{opening}{', '.join(counts[:-1])} and {counts[-1]}." in part
    assert f"the scanner agreed with {first.agreed} of the {first.labelled}." in part
    assert f"the second run agreed with {first.agreed_after_fix} of the same" in part
    assert f"The fourth run agrees with {first.agreed_now} of the first run's" in part
    assert f"The fifth run agrees with {first.agreed_now} of the first run's" in part
    assert first.verdicts_changed == 4
    assert "The fix moved four verdicts" in part
    # One verdict moved between the second and the third run, three more before the fourth,
    # and two more before the fifth.
    assert second.verdicts_changed == 1 + 3 + 2
    assert "Two verdicts moved, both from `NO_SIGNATURE_CHECK` to `UNDETERMINED`" in part
    assert "The fourth run (`evals/survey/fourth_run/`) counted " in part
    assert "and one verdict moved: PrioUpdateRegistry" in part
    assert "Three verdicts moved, all from `NO_SIGNATURE_CHECK` to `UNDETERMINED`." in part
    added = published.signer_lines - second.signer_lines
    assert f"with the same answers and {added} more, three in each EntryPoint" in part
    assert "The third run (`evals/survey/third_run/`) counted " in part


def test_readme_says_how_to_rebuild_the_page_data() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "python evals/website_survey.py" in readme
    assert "website/data/survey.json" in readme
    assert "survey.html" in readme


# --- Names from the registry are made safe to show ------------------------------------------------


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("Token", "Token"),
        ("", ""),
        ("  Spaced\t\nName ", "Spaced Name"),
        ("Line\u2028Break", "Line Break"),
        ("A\x00B", "A�B"),
        ("A\x1b[31mB", "A�[31mB"),
        ("A‮B", "A�B"),
        ("A​B", "A�B"),
        ("A\ud800B", "A�B"),
        ("<img src=x onerror=alert(1)>", "<img src=x onerror=alert(1)>"),
        ("N" * MAX_NAME_CHARS, "N" * MAX_NAME_CHARS),
        ("N" * (MAX_NAME_CHARS + 1), "N" * MAX_NAME_CHARS + "..."),
        ("N" * 5_000, "N" * MAX_NAME_CHARS + "..."),
    ],
)
def test_name_is_shown_printable_and_short(name: str, shown: str) -> None:
    assert display_name(name) == shown
    assert display_name(shown) == shown or shown.endswith("...")


def test_long_contract_name_reaches_the_file_cut() -> None:
    results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    record = next(record for record in results["records"] if record["contracts"])
    record["contracts"][-1]["name"] = "Long" + "x" * 252
    built = build_website_survey(
        Survey.model_validate(results),
        load_labels(),
        load_survey(SECOND_RESULTS_PATH),
        load_survey(FIRST_RESULTS_PATH),
        load_labels(FIRST_LABELS_PATH),
        load_verdict_labels(),
    )
    assert built.rows[record["rank"] - 1].name == "Long" + "x" * (MAX_NAME_CHARS - 4) + "..."


@pytest.mark.parametrize("name", ["Evil\u202e", "Bell\x07", "<b>", "Two Words", "", "x" * 257])
def test_contract_name_that_is_not_an_identifier_never_reaches_the_builder(name: str) -> None:
    """The results refuse such a name, so the cleaning in the builder is a second defence."""
    results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    record = next(record for record in results["records"] if record["contracts"])
    record["contracts"][-1]["name"] = name
    with pytest.raises(ValidationError, match="name must be a Solidity identifier"):
        Survey.model_validate(results)


def test_hostile_name_in_a_hand_label_reaches_the_file_cleaned() -> None:
    """A label's contract name is free text, and the page shows it for a differing line."""
    labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    (wrong,) = [
        label
        for label in labels["labels"]
        if label["source"].endswith("/PrioUpdateRegistry.sol") and label["line"] == 256
    ]
    wrong["contract"] = "Prio\x00\u202e" + "y" * 300
    built = build_website_survey(
        load_survey(),
        HandLabels.model_validate(labels),
        load_survey(SECOND_RESULTS_PATH),
        load_survey(FIRST_RESULTS_PATH),
        load_labels(FIRST_LABELS_PATH),
        load_verdict_labels(),
    )
    (difference,) = built.check.differences
    assert difference.contract == "Prio\ufffd\ufffd" + "y" * (MAX_NAME_CHARS - 6) + "..."
    assert difference.contract.isprintable()
    assert difference.line_ref == "PrioUpdateRegistry.sol:256"


# --- The interval ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("agreed", "total", "percent"),
    [(24, 25, 80), (25, 25, 86), (16, 25, 43), (0, 25, 0), (1, 1, 2), (0, 1, 0), (50, 100, 40)],
)
def test_lower_end_of_the_interval(agreed: int, total: int, percent: int) -> None:
    assert interval_low_percent(agreed, total) == percent


def test_interval_narrows_as_the_sample_grows() -> None:
    assert interval_low_percent(24, 25) < interval_low_percent(96, 100) < 96


@pytest.mark.parametrize(("agreed", "total"), [(1, 0), (0, 0), (-1, 5), (6, 5), (0, -1)])
def test_interval_of_counts_that_do_not_fit_is_refused(agreed: int, total: int) -> None:
    with pytest.raises(ValueError, match="agreed must be between 0 and total"):
        interval_low_percent(agreed, total)


# --- The schema of the file -----------------------------------------------------------------------


def test_file_round_trips_through_json(published: WebsiteSurvey) -> None:
    assert WebsiteSurvey.model_validate_json(published.model_dump_json()) == published
    assert WebsiteSurvey.model_validate_json(render_website_survey(published)) == published


@pytest.mark.parametrize(
    "path",
    [
        ["extra"],
        ["selection", "extra"],
        ["verdicts", 0, "extra"],
        ["check", "extra"],
        ["check", "differences", 0, "extra"],
        ["first_run", "extra"],
        ["second_run", "extra"],
        ["second_run", "verdicts", 0, "extra"],
        ["key_only", "extra"],
        ["verdict_check", "extra"],
        ["verdict_check", "when_made", "extra"],
        ["verdict_check", "differences", 0, "extra"],
        ["rows", 0, "extra"],
        ["rows", 1, "answers", 0, "extra"],
    ],
)
def test_unknown_field_is_refused(payload: dict[str, Any], path: list[Any]) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        WebsiteSurvey.model_validate(_changed(payload, path, 1))


@pytest.mark.parametrize(
    "path",
    [
        *[[field] for field in sorted(WebsiteSurvey.model_fields)],
        *[["selection", field] for field in sorted(SelectionFacts.model_fields)],
        *[["verdicts", 0, field] for field in sorted(VerdictCount.model_fields)],
        *[
            ["check", field]
            for field in sorted(ReadingCheck.model_fields)
            if field != "second_reader_agreed"
        ],
        *[["check", "differences", 0, field] for field in sorted(CheckDifference.model_fields)],
        *[["first_run", field] for field in sorted(FirstRun.model_fields)],
        *[["second_run", field] for field in sorted(SecondRun.model_fields)],
        *[["key_only", field] for field in sorted(KeyOnlyCounts.model_fields)],
        *[["verdict_check", field] for field in sorted(VerdictCheck.model_fields)],
        *[["verdict_check", "when_made", field] for field in sorted(VerdictTally.model_fields)],
        *[
            ["verdict_check", "differences", 0, field]
            for field in sorted(VerdictDifferenceRow.model_fields)
        ],
        *[["rows", 0, field] for field in sorted(SurveyRow.model_fields)],
        *[["rows", 1, "answers", 0, field] for field in sorted(AnswerCount.model_fields)],
    ],
)
def test_every_field_is_required(payload: dict[str, Any], path: list[Any]) -> None:
    with pytest.raises(ValidationError, match="Field required"):
        WebsiteSurvey.model_validate(_without(payload, path))


def test_second_reader_can_be_left_out(payload: dict[str, Any]) -> None:
    survey = WebsiteSurvey.model_validate(_without(payload, ["check", "second_reader_agreed"]))
    assert survey.check.second_reader_agreed is None
    assert WebsiteSurvey.model_validate_json(survey.model_dump_json()) == survey


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (["selection", "chain_id"], 0, "greater than or equal to 1"),
        (["selection", "first_block"], -1, "greater than or equal to 0"),
        (["selection", "last_block"], -1, "greater than or equal to 0"),
        (["selection", "last_block"], 5, "first_block must not be after last_block"),
        (["selection", "step"], 0, "greater than or equal to 1"),
        (["selection", "blocks_sampled"], 0, "greater than or equal to 1"),
        (["selection", "transactions_counted"], -1, "greater than or equal to 0"),
        (["selection", "addresses"], 0, "greater than or equal to 1"),
        (["selection", "addresses"], 49, "differ in how many addresses"),
        (["selection", "skipped_without_code"], -1, "greater than or equal to 0"),
        (["selection", "skipped_delegations"], -1, "greater than or equal to 0"),
        (["scanned"], -1, "greater than or equal to 0"),
        (["scanned"], 42, "status counts do not match the rows"),
        (["not_verified"], -1, "greater than or equal to 0"),
        (["not_verified"], 7, "status counts do not match the rows"),
        (["not_usable"], -1, "greater than or equal to 0"),
        (["not_usable"], 0, "status counts do not match the rows"),
        (["sinks"], -1, "greater than or equal to 0"),
        (["sinks"], 171, "sinks does not match the rows"),
        (["signer_lines"], -1, "greater than or equal to 0"),
        (["signer_lines"], 170, "signer_lines does not match the rows"),
        (["unreached_lines"], -1, "greater than or equal to 0"),
        (["unreached_lines"], 83, "unreached_lines does not match the rows"),
        (["verdicts", 0, "addresses"], -1, "greater than or equal to 0"),
        (["verdicts", 0, "addresses"], 4, "verdict counts do not match the rows"),
        (["verdicts", 0, "verdict"], "MAYBE", "Input should be"),
        (["verdicts", 0, "verdict"], "NOT_SCANNED", "each verdict once, in order"),
        (["verdicts"], [], "each verdict once, in order"),
        (["check", "seed"], -1, "greater than or equal to 0"),
        (["check", "drawn_from"], 0, "greater than or equal to 1"),
        (["check", "drawn_from"], 24, "more sinks labelled than the sample was drawn from"),
        (["check", "drawn_from"], 140, "not drawn from the second run's signer lines"),
        (["check", "left_out"], -1, "greater than or equal to 0"),
        (["check", "left_out"], 24, "not drawn from the second run's signer lines"),
        (["check", "labelled"], 0, "greater than or equal to 1"),
        (["check", "labelled"], 26, "agreed and differences must add up to labelled"),
        (["check", "agreed"], -1, "greater than or equal to 0"),
        (["check", "agreed"], 25, "agreed and differences must add up to labelled"),
        (["check", "agreed_now"], -1, "greater than or equal to 0"),
        (["check", "agreed_now"], 26, "the current run agrees with more labels than there are"),
        (["check", "agreed_now"], 24, "every label the current run differs from"),
        (["check", "interval_low_percent"], -1, "greater than or equal to 0"),
        (["check", "interval_low_percent"], 101, "less than or equal to 100"),
        (["check", "interval_low_percent"], 96, "interval_low_percent does not match the counts"),
        (["check", "differences"], [], "agreed and differences must add up to labelled"),
        (["check", "second_reader_agreed"], -1, "greater than or equal to 0"),
        (["check", "second_reader_agreed"], 26, "agreed on more labels than there are"),
        (["check", "differences", 0, "contract"], "", "at least 1 character"),
        (["check", "differences", 0, "contract"], "c" * 52, "at most"),
        (["check", "differences", 0, "line_ref"], "", "at least 1 character"),
        (["check", "differences", 0, "line_ref"], "f" * 64, "at most"),
        (["check", "differences", 0, "expected"], "MAYBE", "Input should be"),
        (["check", "differences", 0, "found"], "KEY_ONLY", "two different answers"),
        (["first_run", "labelled"], 0, "greater than or equal to 1"),
        (["first_run", "labelled"], 22, "more labels agreed than were given"),
        (["first_run", "agreed"], -1, "greater than or equal to 0"),
        (["first_run", "agreed"], 26, "more labels agreed than were given"),
        (["first_run", "agreed_after_fix"], -1, "greater than or equal to 0"),
        (["first_run", "agreed_after_fix"], 26, "more labels agreed than were given"),
        (["first_run", "agreed_now"], -1, "greater than or equal to 0"),
        (["first_run", "agreed_now"], 26, "more labels agreed than were given"),
        (["first_run", "agreed_now"], 24, "every label the current run differs from"),
        (["first_run", "verdicts"], [], "each verdict once, in order"),
        (["first_run", "verdicts_changed"], -1, "greater than or equal to 0"),
        (["second_run", "verdicts"], [], "each verdict once, in order"),
        (["second_run", "verdicts", 0, "verdict"], "NOT_SCANNED", "each verdict once, in order"),
        (["second_run", "verdicts", 0, "verdict"], "MAYBE", "Input should be"),
        (["second_run", "verdicts", 0, "addresses"], -1, "greater than or equal to 0"),
        (["second_run", "verdicts_changed"], -1, "greater than or equal to 0"),
        (["second_run", "verdicts_changed"], "one", "Input should be a valid integer"),
        (["second_run", "signer_lines"], -1, "greater than or equal to 0"),
        (["second_run", "signer_lines"], "many", "Input should be a valid integer"),
        (["second_run", "signer_lines"], None, "Input should be a valid integer"),
        (["second_run", "signer_lines"], 165, "not drawn from the second run's signer lines"),
        (["second_run", "signer_lines"], 175, "not drawn from the second run's signer lines"),
        (["rows"], [], "at least 1 item"),
        (["rows", 0, "rank"], 0, "greater than or equal to 1"),
        (["rows", 0, "rank"], 2, "ranked from 1 without a gap"),
        (["rows", 0, "address"], "0x" + "AB" * 20, "String should match pattern"),
        (["rows", 0, "address"], "0x" + "ab" * 19, "String should match pattern"),
        (["rows", 0, "address"], "0x" + "ab" * 20 + "\n", "String should match pattern"),
        (["rows", 0, "address"], "javascript:alert(1)", "String should match pattern"),
        (["rows", 0, "transactions"], 0, "greater than or equal to 1"),
        (["rows", 0, "name"], "n" * 52, "at most"),
        (["rows", 0, "name"], None, "Input should be a valid string"),
        (["rows", 0, "behind_proxy"], "perhaps", "Input should be a valid boolean"),
        (["rows", 0, "unscanned_implementations"], -1, "greater than or equal to 0"),
        (["rows", 0, "status"], "MAYBE", "Input should be"),
        (["rows", 0, "status"], "NOT_VERIFIED", "only an address that was not scanned"),
        (["rows", 0, "verdict"], "MAYBE", "Input should be"),
        (["rows", 0, "verdict"], "NOT_SCANNED", "only an address that was not scanned"),
        (["rows", 5, "key_only"], None, "key_only does not follow from the verdict"),
        (["rows", 5, "key_only"], "SOME_CHECKS", "key_only does not follow from the verdict"),
        (["rows", 6, "key_only"], "EVERY_CHECK", "key_only does not follow from the verdict"),
        (["rows", 6, "key_only"], None, "key_only does not follow from the verdict"),
        (["rows", 0, "key_only"], "EVERY_CHECK", "key_only does not follow from the verdict"),
        (["rows", 0, "key_only"], "SOME_CHECKS", "key_only does not follow from the verdict"),
        (["rows", 8, "key_only"], "SOME_CHECKS", "key_only does not follow from the verdict"),
        (["rows", 5, "key_only"], "MAYBE", "Input should be"),
        (["rows", 5, "key_only"], "KEY_ONLY_PATH", "Input should be"),
        (["rows", 5, "key_only"], 1, "Input should be"),
        (["rows", 5, "unscanned_implementations"], 1, "is code that was not scanned"),
        (["rows", 5, "code_not_scanned"], True, "key_only does not follow from the verdict"),
        (["rows", 5, "code_not_scanned"], "perhaps", "Input should be a valid boolean"),
        (["rows", 5, "code_not_scanned"], None, "Input should be a valid boolean"),
        (["rows", 0, "code_not_scanned"], True, "has no such verdict"),
        (["rows", 1, "code_not_scanned"], True, "has no such verdict"),
        (["rows", 8, "code_not_scanned"], True, "has no such verdict"),
        (["key_only", "every_check"], -1, "greater than or equal to 0"),
        (["key_only", "every_check"], 3, "the key-only counts do not match the rows"),
        (["key_only", "every_check"], "two", "Input should be a valid integer"),
        (["key_only", "some_checks"], -1, "greater than or equal to 0"),
        (["key_only", "some_checks"], 2, "the key-only counts do not match the rows"),
        (["key_only", "some_checks"], None, "Input should be a valid integer"),
        (["key_only"], {"every_check": 3, "some_checks": 2}, "the key-only counts do not match"),
        (["rows", 0, "checked"], -1, "greater than or equal to 0"),
        (["rows", 0, "checked"], 1, "more sinks checked than the address has"),
        (["rows", 0, "differing"], -1, "greater than or equal to 0"),
        (["rows", 0, "differing"], 1, "more labels differ than were checked"),
        (["rows", 1, "checked"], 2, "do not hold every labelled sink"),
        (["rows", 1, "answers", 0, "lines"], 0, "greater than or equal to 1"),
        (["rows", 1, "answers", 0, "answer"], "MAYBE", "Input should be"),
        (["rows", 8, "name"], "Named", "has no name and no answers"),
        (["rows", 0, "read"], None, "every scanned address, and no other, has a reading"),
        (["rows", 0, "read"], "MAYBE", "Input should be"),
        (["rows", 8, "read"], "NO_SIGNATURE_CHECK", "every scanned address, and no other"),
        (["rows", 0, "read"], "SOURCE_MISSING", "reading_agrees does not match"),
        (["rows", 0, "reading_agrees"], False, "reading_agrees does not match"),
        (["rows", 0, "reading_agrees"], None, "reading_agrees does not match"),
        (["rows", 8, "reading_agrees"], True, "reading_agrees does not match"),
        (["rows", 0, "reading_agrees"], "perhaps", "Input should be a valid boolean"),
        (["rows", 2, "reading_agrees"], True, "reading_agrees does not match"),
        (["verdict_check", "labelled"], 0, "greater than or equal to 1"),
        (["verdict_check", "labelled"], 44, "agreed and differences must add up to labelled"),
        (["verdict_check", "agreed"], -1, "greater than or equal to 0"),
        (["verdict_check", "agreed"], 33, "agreed and differences must add up to labelled"),
        (["verdict_check", "answered"], -1, "greater than or equal to 0"),
        (["verdict_check", "answered"], 44, "must not fall in size"),
        (["verdict_check", "answered"], 36, "the verdict check's counts do not match the rows"),
        (["verdict_check", "answered_agreed"], -1, "greater than or equal to 0"),
        (["verdict_check", "answered_agreed"], 38, "must not fall in size"),
        (["verdict_check", "answered_agreed"], 29, "the verdict check's counts do not match"),
        (["verdict_check", "readers_agreed"], -1, "greater than or equal to 0"),
        (["verdict_check", "readers_agreed"], 44, "the readers agreed on more addresses"),
        (["verdict_check", "when_made"], None, "Input should be a valid dictionary"),
        (["verdict_check", "when_made", "agreed"], -1, "greater than or equal to 0"),
        (["verdict_check", "when_made", "agreed"], 27, "must not be more than answered or agreed"),
        (["verdict_check", "when_made", "agreed"], 35, "when_made counts more addresses"),
        (["verdict_check", "when_made", "answered"], -1, "greater than or equal to 0"),
        (
            ["verdict_check", "when_made", "answered"],
            27,
            "must not be more than answered or agreed",
        ),
        (["verdict_check", "when_made", "answered"], 39, "when_made counts more addresses"),
        (["verdict_check", "when_made", "answered_agreed"], -1, "greater than or equal to 0"),
        (
            ["verdict_check", "when_made", "answered_agreed"],
            34,
            "must not be more than answered or agreed",
        ),
        (["verdict_check", "when_made", "answered_agreed"], 26, "when_made counts more addresses"),
        (["verdict_check", "differences"], [], "agreed and differences must add up to labelled"),
        (["verdict_check", "differences", 0, "rank"], 0, "greater than or equal to 1"),
        (["verdict_check", "differences", 0, "rank"], 2, "differences do not match the rows"),
        (["verdict_check", "differences", 0, "rank"], 14, "in rank order, each rank once"),
        (["verdict_check", "differences", 0, "contract"], "", "at least 1 character"),
        (["verdict_check", "differences", 0, "contract"], "c" * 52, "at most"),
        (["verdict_check", "differences", 0, "read"], "MAYBE", "Input should be"),
        (
            ["verdict_check", "differences", 0, "read"],
            "CONTRACT_SIGNERS_ACCEPTED",
            "a verdict the reading does not agree with",
        ),
        (["verdict_check", "differences", 0, "read"], "SOURCE_MISSING", "do not match the rows"),
        (["verdict_check", "differences", 0, "found"], "MAYBE", "Input should be"),
        (
            ["verdict_check", "differences", 0, "found"],
            "UNDETERMINED",
            "a verdict the reading does not agree with",
        ),
        (["verdict_check", "differences", 0, "found"], "NOT_SCANNED", "do not match the rows"),
        (["rows", 8, "behind_proxy"], True, "has no name and no answers"),
    ],
)
def test_file_that_breaks_a_rule_is_refused(
    payload: dict[str, Any], path: list[Any], value: Any, message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        WebsiteSurvey.model_validate(_changed(payload, path, value))


def test_row_with_an_answer_counted_twice_is_refused(payload: dict[str, Any]) -> None:
    answers = payload["rows"][1]["answers"]
    with pytest.raises(ValidationError, match="an answer is counted twice"):
        WebsiteSurvey.model_validate(_changed(payload, ["rows", 1, "answers"], answers * 2))


def test_address_with_two_rows_is_refused(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="an address has two rows"):
        WebsiteSurvey.model_validate(
            _changed(payload, ["rows", 1, "address"], payload["rows"][0]["address"])
        )


def test_differences_out_of_rank_order_are_refused(payload: dict[str, Any]) -> None:
    differences = payload["verdict_check"]["differences"]
    swapped = [differences[1], differences[0], *differences[2:]]
    with pytest.raises(ValidationError, match="in rank order, each rank once"):
        WebsiteSurvey.model_validate(_changed(payload, ["verdict_check", "differences"], swapped))


def test_rows_the_verdict_cases_rely_on(payload: dict[str, Any]) -> None:
    """The cases above use the first difference and the third row, which is that address."""
    first = payload["verdict_check"]["differences"][0]
    assert (first["rank"], first["read"], first["found"]) == (
        3,
        "FORWARDED_ONLY",
        "CONTRACT_SIGNERS_ACCEPTED",
    )
    assert payload["rows"][2]["reading_agrees"] is False
    assert payload["rows"][0]["read"] == "NO_SIGNATURE_CHECK"
    assert payload["verdict_check"]["differences"][1]["rank"] == 14
    assert (payload["rows"][4]["name"], payload["rows"][4]["code_not_scanned"]) == (
        "OwnedProxy",
        True,
    )
    assert payload["rows"][4]["unscanned_implementations"] == 0
    assert [payload["rows"][index]["code_not_scanned"] for index in (0, 1, 5, 8)] == [False] * 4
    assert [payload["rows"][index]["verdict"] for index in (0, 1, 8)] == [
        "NO_SIGNATURE_CHECK",
        "CONTRACT_SIGNERS_ACCEPTED",
        "NOT_SCANNED",
    ]
    assert (payload["rows"][5]["name"], payload["rows"][5]["key_only"]) == ("Bot", "EVERY_CHECK")
    assert payload["rows"][5]["unscanned_implementations"] == 0
    assert payload["rows"][6]["key_only"] == "SOME_CHECKS"
    assert payload["rows"][0]["key_only"] is None and payload["rows"][8]["key_only"] is None
    assert payload["key_only"] == {"every_check": 2, "some_checks": 3}
    assert payload["second_run"]["signer_lines"] == 166
    assert payload["signer_lines"] == 175


def test_second_run_with_more_signer_lines_than_the_current_run_is_refused(
    payload: dict[str, Any],
) -> None:
    """The page gives the difference as lines added, so it must not be below zero."""
    more = payload["signer_lines"] + 1
    grown = _changed(payload, ["second_run", "signer_lines"], more)
    grown = _changed(grown, ["check", "left_out"], more - payload["check"]["drawn_from"])
    with pytest.raises(ValidationError, match="more signer lines than the current run"):
        WebsiteSurvey.model_validate(grown)
    same = payload["signer_lines"]
    level = _changed(payload, ["second_run", "signer_lines"], same)
    level = _changed(level, ["check", "left_out"], same - payload["check"]["drawn_from"])
    assert WebsiteSurvey.model_validate(level).second_run.signer_lines == same


def test_row_that_was_not_scanned_is_the_ninth(payload: dict[str, Any]) -> None:
    """The two cases above that use row 8 rely on it being an address without source."""
    assert payload["rows"][8]["status"] == "NOT_VERIFIED"
    assert payload["rows"][1]["answers"]
    assert payload["rows"][0]["answers"] == []


# --- Reading and writing the file -----------------------------------------------------------------


def test_file_is_written_where_asked_and_read_back(
    tmp_path: Path, published: WebsiteSurvey
) -> None:
    path = tmp_path / "nested" / "survey.json"
    write_website_survey(published, path)
    assert load_website_survey(path) == published
    assert path.read_text(encoding="utf-8") == DEFAULT_OUTPUT.read_text(encoding="utf-8")


def test_missing_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(WebsiteSurveyError, match="website survey not found"):
        load_website_survey(tmp_path / "survey.json")


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", '{"rows": []}', "null"])
def test_file_that_is_not_a_survey_is_reported(tmp_path: Path, text: str) -> None:
    path = tmp_path / "survey.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(WebsiteSurveyError, match="invalid website survey"):
        load_website_survey(path)


def test_command_writes_the_file_and_says_what_it_holds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], published: WebsiteSurvey
) -> None:
    path = tmp_path / "survey.json"
    assert main(["--output", str(path)]) == 0
    assert load_website_survey(path) == published
    out = capsys.readouterr().out
    assert f"Wrote {path}" in out
    assert f"{len(published.rows)} addresses, {published.scanned} scanned" in out
    assert "  check by reading: 24 of 25 when made, 25 of 25 now\n" in out
    assert "  verdicts that agree with a reading: 33 of 43 when made, 37 of 43 now\n" in out


def test_default_output_is_the_site_data_directory() -> None:
    assert DEFAULT_OUTPUT == WEBSITE / "data" / "survey.json"


# --- The page -------------------------------------------------------------------------------------


def _page() -> str:
    return (WEBSITE / "survey.html").read_text(encoding="utf-8")


def _script() -> str:
    return (WEBSITE / "survey.js").read_text(encoding="utf-8")


def _named_function(text: str, name: str) -> str:
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start)]


def _object_keys(text: str, name: str) -> list[str]:
    """The keys of the object literal assigned to the constant ``name``."""
    start = text.index(f"const {name} = {{")
    body = text[start : text.index("\n};\n", start)]
    return re.findall(r"^  ([A-Z_]+):", body, re.MULTILINE)


def test_page_loads_its_script_after_the_shared_one() -> None:
    page = _page()
    scripts = re.findall(r'<script src="([^"]+)"></script>', page)
    assert scripts == ["site.js", "survey.js"]
    assert page.index("</main>") < page.index('<script src="site.js">')


def test_page_has_the_places_the_script_fills() -> None:
    page = _page()
    for element_id in (
        "survey-status",
        "check-differences",
        "verdict-differences",
        "survey-table",
        "survey-rows",
    ):
        assert f'id="{element_id}"' in page
        assert f'"#{element_id}"' in _script()
    assert '<table class="survey-table" id="survey-table" role="table" hidden>' in page
    assert 'id="survey-status" role="status"' in page


def test_every_figure_on_the_page_is_one_the_script_gives() -> None:
    wanted = set(re.findall(r'data-fill="([a-z0-9-]+)"', _page()))
    body = _named_function(_script(), "figures")
    given = set(re.findall(r'^    "?([a-z][a-z0-9-]*)"?:', body, re.MULTILINE))
    assert wanted == given
    assert len(wanted) >= 15
    # A figure the script has no value for is shown as a dash, not as "undefined".
    fill = _named_function(_script(), "fill")
    assert 'target.textContent = Object.hasOwn(values, key) ? values[key] : "–";' in fill


FIGURE_SOURCES = {
    "addresses": "count(selection.addresses)",
    "transactions-counted": "count(selection.transactions_counted)",
    "scanned": "count(survey.scanned)",
    "not-verified": "count(survey.not_verified)",
    "not-usable": "count(survey.not_usable)",
    "signer-lines": "count(survey.signer_lines)",
    "unreached-lines": "count(survey.unreached_lines)",
    "verdict-accepted": 'count(verdicts.get("CONTRACT_SIGNERS_ACCEPTED"))',
    "verdict-key-only": 'count(verdicts.get("KEY_ONLY_PATH"))',
    "key-only-every": "count(keyOnly.every_check)",
    "key-only-some": "count(keyOnly.some_checks)",
    "verdict-none": 'count(verdicts.get("NO_SIGNATURE_CHECK"))',
    "verdict-undetermined": 'count(verdicts.get("UNDETERMINED"))',
    "verdict-not-scanned": 'count(verdicts.get("NOT_SCANNED"))',
    "check-agreed": "count(check.agreed)",
    "check-labelled": "count(check.labelled)",
    "check-now": "outOf(check.agreed_now, check.labelled)",
    "check-drawn-from": "count(check.drawn_from)",
    "check-seed": 'Number.isInteger(check.seed) && check.seed >= 0 ? String(check.seed) : "–"',
    "check-interval": "`${count(check.interval_low_percent)}%`",
    "reader-agreed": "count(check.second_reader_agreed)",
    "read-agreed": "count(read.agreed)",
    "read-labelled": "count(read.labelled)",
    "read-answered-agreed": "count(read.answered_agreed)",
    "read-answered": "count(read.answered)",
    "read-readers-agreed": "count(read.readers_agreed)",
    "read-made-agreed": "outOf(made.agreed, read.labelled)",
    "read-made-answered": "outOf(made.answered_agreed, made.answered)",
    "first-agreed": "outOf(first.agreed, first.labelled)",
    "first-after-fix": "outOf(first.agreed_after_fix, first.labelled)",
    "first-now": "outOf(first.agreed_now, first.labelled)",
    "first-changed": "count(first.verdicts_changed)",
    "second-accepted": 'count(earlier.get("CONTRACT_SIGNERS_ACCEPTED"))',
    "second-key-only": 'count(earlier.get("KEY_ONLY_PATH"))',
    "second-changed": "count(second.verdicts_changed)",
    "lines-added": "linesAdded(survey.signer_lines, second.signer_lines)",
}
"""What the script reads for each figure on the page. No browser runs in the unit tests."""


def test_each_figure_is_read_from_its_own_field(published: WebsiteSurvey) -> None:
    body = _named_function(_script(), "figures")
    read = dict(re.findall(r'^    "?([a-z][a-z0-9-]*)"?: (.+),$', body, re.MULTILINE))
    assert read == FIGURE_SOURCES
    assert "const verdicts = verdictCounts(survey.verdicts);" in body
    assert "const selection = survey.selection || {};" in body
    assert "const check = survey.check || {};" in body
    assert "const first = survey.first_run || {};" in body
    assert "const second = survey.second_run || {};" in body
    assert "const earlier = verdictCounts(second.verdicts);" in body
    assert "const read = survey.verdict_check || {};" in body
    assert "const made = read.when_made || {};" in body
    assert "const keyOnly = survey.key_only || {};" in body
    # Every field the script reads is one the file has.
    stored = published.model_dump()
    holders = {
        "survey": stored,
        "selection": stored["selection"],
        "check": stored["check"],
        "first": stored["first_run"],
        "second": stored["second_run"],
        "read": stored["verdict_check"],
        "made": stored["verdict_check"]["when_made"],
        "keyOnly": stored["key_only"],
    }
    seen = set()
    for source in (*FIGURE_SOURCES.values(), "second.verdicts", "read.when_made"):
        for holder, field in re.findall(
            r"\b(survey|selection|check|first|second|read|made|keyOnly)\.([a-z_]+)", source
        ):
            assert field in holders[holder], source
            seen.add(holder)
    assert seen == set(holders)
    counts = _named_function(_script(), "verdictCounts")
    assert "counts.set(entry.verdict, entry.addresses);" in counts


def test_lines_added_is_the_current_count_less_the_second_runs() -> None:
    body = " ".join(_named_function(_script(), "linesAdded").split())
    assert body.startswith("function linesAdded(now, then) {")
    assert 'if (!Number.isSafeInteger(now) || !Number.isSafeInteger(then)) { return "–"; }' in body
    assert body.endswith("return count(now - then);")
    # ``count`` gives the dash for a number below zero, so a file with fewer lines shows none.
    count = " ".join(_named_function(_script(), "count").split())
    assert "Number.isInteger(value) && value >= 0" in count


# --- The scope of a key-only path ----------------------------------------------------------------


def test_scope_of_each_row_is_the_one_its_record_has(published: WebsiteSurvey) -> None:
    survey = load_survey()
    assert [row.key_only for row in published.rows] == [
        record.key_only_scope for record in survey.records
    ]
    for row in published.rows:
        assert (row.key_only is not None) == (row.verdict == Verdict.KEY_ONLY_PATH)
    named = {row.name: row.key_only for row in published.rows if row.key_only is not None}
    assert named == {
        "Bot": KeyOnlyScope.EVERY_CHECK,
        "CompressedOracleV1": KeyOnlyScope.EVERY_CHECK,
        "UniversalRouter": KeyOnlyScope.SOME_CHECKS,
        "PrioUpdateRegistry": KeyOnlyScope.SOME_CHECKS,
        "AggregationRouterV6": KeyOnlyScope.SOME_CHECKS,
    }
    counts = Counter(row.key_only for row in published.rows)
    assert published.key_only == KeyOnlyCounts(
        every_check=counts[KeyOnlyScope.EVERY_CHECK], some_checks=counts[KeyOnlyScope.SOME_CHECKS]
    )


@pytest.mark.parametrize(
    "path",
    [
        FIRST_RESULTS_PATH,
        SECOND_RESULTS_PATH,
        THIRD_RESULTS_PATH,
        FOURTH_RESULTS_PATH,
        RESULTS_PATH,
    ],
)
def test_row_of_every_record_of_every_run_agrees_with_its_scope(path: Path) -> None:
    """The row works the scope out again from its counts. A row that disagreed would not build."""
    survey = load_survey(path)
    scopes = []
    for record in survey.records:
        read = ReaderLabel.NO_SIGNATURE_CHECK if record.contracts else None
        row = _row(record, 0, 0, read)
        assert row.key_only is record.key_only_scope
        scopes.append(row.key_only)
    assert (
        sum(scope is not None for scope in scopes) == survey.summary.verdicts[Verdict.KEY_ONLY_PATH]
    )


def _one_contract(answers: Sequence[SignerSupport], forwards: bool = False) -> SurveyedContract:
    return SurveyedContract.model_validate(
        {
            "address": "0x" + "11" * 20,
            "role": "contract",
            "name": "Token",
            "match": "exact_match",
            "sources_published": 1,
            "sources_scanned": 1,
            "sources_digest": "0" * 64,
            "entry_points_found": True,
            "forwards_calls": forwards,
            "sinks": [
                {"source": "T.sol", "line": line, "pattern": "ecrecover", "signer_support": answer}
                for line, answer in enumerate(answers, start=1)
            ],
        }
    )


@pytest.mark.parametrize(("unscanned", "forwards"), [(0, False), (1, False), (0, True), (1, True)])
def test_row_and_survey_module_give_the_same_scope_for_every_set_of_answers(
    payload: dict[str, Any], unscanned: int, forwards: bool
) -> None:
    """Every subset of the eight answers, with and without code that was not scanned."""
    values = list(SignerSupport)
    gone = [
        UnscannedImplementation(address="0x" + "22" * 20, status=Status.NOT_VERIFIED)
    ] * unscanned
    seen: Counter[KeyOnlyScope | None] = Counter()
    for chosen in range(1 << len(values)):
        answers = [value for bit, value in enumerate(values) if chosen >> bit & 1]
        contracts = [_one_contract(answers, forwards)]
        verdict, scope = verdict_of(contracts, gone), key_only_scope(contracts, gone)
        unread = code_not_scanned(contracts, gone)
        assert unread is bool(unscanned or forwards)
        seen[scope] += 1
        row = dict(payload["rows"][5])
        row.update(
            verdict=verdict.value,
            unscanned_implementations=unscanned,
            code_not_scanned=unread,
            answers=[{"answer": answer.value, "lines": 1} for answer in answers],
            read="NO_SIGNATURE_CHECK",
            reading_agrees=verdict == Verdict.NO_SIGNATURE_CHECK,
            checked=0,
            differing=0,
        )
        for candidate in (None, *KeyOnlyScope):
            row["key_only"] = None if candidate is None else candidate.value
            if candidate is scope:
                assert SurveyRow.model_validate(row).key_only is scope
            else:
                with pytest.raises(ValidationError, match="key_only does not follow"):
                    SurveyRow.model_validate(row)
        other = bool(set(answers) & (ACCEPTING | UNSETTLED)) or unread
        if unread:
            assert verdict in (Verdict.KEY_ONLY_PATH, Verdict.UNDETERMINED)
        if SignerSupport.KEY_ONLY in answers:
            assert scope is (KeyOnlyScope.SOME_CHECKS if other else KeyOnlyScope.EVERY_CHECK)
        else:
            assert scope is None
    assert all(seen.values()) and set(seen) == {None, *KeyOnlyScope} - (
        {KeyOnlyScope.EVERY_CHECK} if unscanned or forwards else set()
    )


def test_key_only_counts_round_trip_and_forbid_unknown_fields() -> None:
    counts = KeyOnlyCounts(every_check=2, some_checks=3)
    assert KeyOnlyCounts.model_validate_json(counts.model_dump_json()) == counts
    assert counts.model_dump() == {"every_check": 2, "some_checks": 3}
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        KeyOnlyCounts.model_validate({"every_check": 2, "some_checks": 3, "none": 0})
    for field in ("every_check", "some_checks"):
        with pytest.raises(ValidationError, match="Field required"):
            KeyOnlyCounts.model_validate({field: 1})


def test_readme_names_the_addresses_of_each_group(published: WebsiteSurvey) -> None:
    part = " ".join(_readme_current_part().split())
    key_only = [row for row in published.rows if row.key_only is not None]
    every = [row for row in key_only if row.key_only == KeyOnlyScope.EVERY_CHECK]
    some = [row for row in key_only if row.key_only == KeyOnlyScope.SOME_CHECKS]
    opening = f"In {len(every)} of the {len(key_only)} addresses every signature check the"
    assert f"{opening} contract reaches is key-only (`EVERY_CHECK`):" in part
    assert f"In the other {len(some)} a key-only check stands beside one that a contract" in part
    first = part[part.index("(`EVERY_CHECK`):") : part.index("In the other")]
    second = part[part.index("(`SOME_CHECKS`):") : part.index("The scanner does not say")]
    name = re.compile(r"\b[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*\b")
    assert set(name.findall(first)) == {row.name for row in every}
    # The README calls AggregationRouterV6 by the name people know it by.
    assert "the 1inch router" in second
    assert set(name.findall(second)) | {"AggregationRouterV6"} == {row.name for row in some}
    for text, rows in ((first, every), (second, some)):
        for rank in re.findall(r"rank (\d+)", text):
            assert int(rank) in {row.rank for row in rows}
    assert "`key_only_scope` in `deployed.survey`" in part
    assert "The scanner does not say whether the two checks are for the same party." in part
    assert "Neither group says that a contract account is shut out." in part
    assert "In the 1inch router they are: `fillOrder` recovers the maker's key" in part
    assert "`fillContractOrder`, serves a maker that is a contract." in part
    assert "In PrioUpdateRegistry they are not: the key is recovered for one party" in part
    oracle = "CompressedOracleV1 has a separate function for pushers that are contracts"
    assert f"{oracle}, which checks no signature" in part
    assert "the scanner does not look for such a route" in part
    # What the README says of three contracts is what the readers wrote of them.
    notes = {label.contract: label.note for label in load_verdict_labels().labels}
    assert "allowContractPushers" in notes["CompressedOracleV1"]
    assert "instead of checking a signature" in notes["CompressedOracleV1"]
    assert "fillContractOrder" in notes["AggregationRouterV6"]
    assert "different parties" in notes["PrioUpdateRegistry"]


def test_command_says_how_many_key_only_paths_stand_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--output", str(tmp_path / "survey.json")]) == 0
    out = capsys.readouterr().out
    assert "  key-only paths: 2 where every check is key-only, 3 beside other checks\n" in out


def test_page_puts_each_figure_beside_its_own_words() -> None:
    page = " ".join(_page().split())
    for key, words in {
        "verdict-accepted": "Accept a contract signer",
        "verdict-key-only": "Have a key-only path",
        "verdict-none": "Reach no signature check",
        "check-agreed": "Lines the scanner got right",
        "check-interval": "Lower end of a 95% interval",
        "reader-agreed": "Lines a second reader matched",
        "read-agreed": "Verdicts the reading agrees with",
        "read-answered-agreed": "Where the scanner gave a verdict",
        "read-readers-agreed": "Addresses the readers agreed on",
    }.items():
        assert f'<strong data-fill="{key}">–</strong> <span>{words}</span>' in page
    assert 'of <span data-fill="scanned">–</span> scanned.' in page
    assert 'drawn from <span data-fill="check-drawn-from">–</span> with seed' in page
    assert '<span data-fill="verdict-undetermined">–</span> more could not be settled' in page
    assert '<span data-fill="not-verified">–</span> are not verified on Sourcify' in page
    assert '<span data-fill="unreached-lines">–</span> of them are in library code' in page
    assert 'of <span data-fill="read-labelled">–</span> scanned addresses.' in page
    assert 'of <span data-fill="read-answered">–</span>. The rest it left undetermined.' in page
    # Each figure of another run stands in a sentence that names the run.
    assert (
        'the fifth run agrees with <span data-fill="check-now">–</span> of the same lines' in page
    )
    assert 'The <span data-fill="lines-added">–</span> lines the fourth run added were' in page
    made = 'on the second run, <span data-fill="read-made-agreed">–</span> agreed, and '
    assert f'{made}<span data-fill="read-made-answered">–</span> where the scanner gave' in page
    assert 'the scanner agreed with <span data-fill="first-agreed">–</span> lines' in page
    assert 'the verdict of <span data-fill="first-changed">–</span> addresses.' in page
    assert 'the second run agreed with <span data-fill="first-after-fix">–</span>.' in page
    counted = 'The second run counted <span data-fill="second-accepted">–</span> addresses that '
    assert (
        f'{counted}accept a contract signer and <span data-fill="second-key-only">–</span>' in page
    )
    assert "which changed the verdict of one address, PrioUpdateRegistry, and" in page
    assert (
        'found <span data-fill="lines-added">–</span> more lines, three in each EntryPoint' in page
    )
    changed = 'In all, <span data-fill="second-changed">–</span> verdicts differ from the second'
    assert f"{changed} run's." in page
    assert 'the fifth run agrees with <span data-fill="first-now">–</span>, which is not' in page
    assert "moved those two verdicts to undetermined. In all, <span" in page


def test_script_shows_the_table_the_differences_and_the_notes() -> None:
    script = _script()
    show = _named_function(script, "showSurvey")
    steps = [
        "fill(figures(survey));",
        "showDifferences(survey.check || {});",
        "showVerdictDifferences(survey.verdict_check || {});",
        "showRows(survey);",
        "if (status) status.hidden = true;",
    ]
    assert [show.index(step) for step in steps] == sorted(show.index(step) for step in steps)
    load = _named_function(script, "loadSurvey")
    assert 'if (!response.ok) {\n    throw new Error("missing survey");' in load
    rows = _named_function(script, "showRows")
    assert "table.hidden = rows.length === 0;" in rows
    cells = [
        "numberCell(row.rank),",
        "contractCell(row),",
        'numberCell(row.transactions, "tx"),',
        "verdictCell(row),",
    ]
    assert [rows.index(cell) for cell in cells] == sorted(rows.index(cell) for cell in cells)
    headings = re.findall(r'role="columnheader"[^>]*>([^<]+)<', _page())
    assert headings == ["Rank", "Contract", "Transactions", "Verdict"]
    differences = _named_function(script, "showDifferences")
    assert "const expected = labelFor(ANSWER_LABELS, difference.expected);" in differences
    assert "const found = labelFor(ANSWER_LABELS, difference.found);" in differences
    assert "`: the reader says ${expected}, the scanner said ${found}.`" in differences
    read = _named_function(script, "showVerdictDifferences")
    assert "const reading = labelFor(READ_LABELS, difference.read);" in read
    assert "const found = labelFor(VERDICT_LABELS, difference.found);" in read
    assert '`: read as "${reading}", the scanner says "${found}".`' in read
    assert "`${String(difference.contract)}, rank ${count(difference.rank)}`" in read
    contract = _named_function(script, "contractCell")
    assert "row.behind_proxy === true ? `${row.name}, behind a proxy` : row.name;" in contract
    answers = _named_function(script, "answersText")
    assert "row.unscanned_implementations > 0) {" in answers
    assert "`${count(entry.lines)} ${labelFor(ANSWER_LABELS, entry.answer)}`" in answers
    verdict = _named_function(script, "verdictCell")
    assert "if (Number.isInteger(row.checked) && row.checked > 0) {" in verdict
    assert "if (differing > 0) {" in verdict
    assert "`${lines} checked by reading, ${count(differing)} differing`" in verdict
    assert "`${lines} checked by reading, none differing`" in verdict
    assert 'if (typeof row.read === "string") {' in verdict
    assert "if (row.reading_agrees === true) {" in verdict
    assert 'reading.textContent = "Reading the contract agrees";' in verdict
    assert "reading.textContent = `Read as: ${labelFor(READ_LABELS, row.read)}`;" in verdict
    # The scope of a key-only path is shown under the verdict, for that verdict alone.
    scope = " ".join(verdict.split())
    guard = (
        'if ( row.verdict === "KEY_ONLY_PATH" && typeof row.key_only === "string" && '
        "Object.hasOwn(KEY_ONLY_LABELS, row.key_only) ) {"
    )
    assert guard in scope
    assert "scope.dataset.scope = row.key_only;" in scope
    assert "scope.textContent = KEY_ONLY_LABELS[row.key_only];" in scope
    assert scope.index(guard) < scope.index("scope.textContent = ")
    assert scope.index("td.append(tag);") < scope.index("td.append(scope);")
    assert "innerHTML" not in script
    assert _object_keys(script, "KEY_ONLY_LABELS") == [scope.value for scope in KeyOnlyScope]
    labels = script[script.index("const KEY_ONLY_LABELS = {") :]
    labels = labels[: labels.index("};")]
    assert 'EVERY_CHECK: "Every signature check reached is key-only",' in labels
    assert 'SOME_CHECKS: "Beside a check that is not key-only, or not settled",' in labels


def test_every_figure_starts_as_a_dash_and_not_as_a_number() -> None:
    for inner in re.findall(r"data-fill=\"[a-z0-9-]+\">([^<]*)<", _page()):
        assert inner == "–"


def test_script_has_a_label_for_every_verdict_answer_and_status() -> None:
    script = _script()
    assert _object_keys(script, "VERDICT_LABELS") == [verdict.value for verdict in Verdict]
    assert sorted(_object_keys(script, "ANSWER_LABELS")) == sorted(
        answer.value for answer in SignerSupport
    )
    assert _object_keys(script, "READ_LABELS") == [label.value for label in ReaderLabel]
    assert sorted(_object_keys(script, "STATUS_LABELS")) == sorted(
        status.value for status in Status if status != Status.SCANNED
    )


def test_script_shows_an_unknown_value_as_text_not_as_a_property() -> None:
    label = _named_function(_script(), "labelFor")
    assert 'if (typeof value !== "string") return "";' in label
    assert "Object.hasOwn(labels, value) ? labels[value] : value" in label
    verdict = _named_function(_script(), "verdictCell")
    guard = 'typeof row.verdict === "string" && Object.hasOwn(VERDICT_LABELS, row.verdict)'
    assert verdict.index(guard) < verdict.index("tag.dataset.verdict = row.verdict;")


def test_script_reads_counts_as_numbers() -> None:
    count = _named_function(_script(), "count")
    assert "Number.isInteger(value) && value >= 0" in count
    assert '"–"' in count


def test_script_reads_only_the_survey_data_file() -> None:
    script = _script()
    assert re.findall(r"const [A-Z_]+_URL = \"([^\"]+)\";", script) == [
        "data/survey.json",
        "https://etherscan.io/address/",
    ]
    assert re.findall(r"fetch\(([^)]*)\)", script) == ["SURVEY_URL"]
    assert (WEBSITE / "data" / "survey.json").is_file()


def test_script_names_no_host_but_the_explorer() -> None:
    script = _script()
    assert re.findall(r"https?:(?://)([A-Za-z0-9.\-]+)", script) == ["etherscan.io"]
    assert "http:" not in script


def test_script_sets_a_link_only_for_a_checked_address() -> None:
    script = _script()
    assert "const ADDRESS = /^0x[0-9a-f]{40}$/;" in script
    builder = _named_function(script, "addressNode")
    check = builder.index('if (typeof address !== "string" || !ADDRESS.test(address)) {')
    assert check < builder.index("link.href = `${EXPLORER_ADDRESS_URL}${address}`;")
    assert 'link.target = "_blank";' in builder
    assert 'link.rel = "noopener noreferrer";' in builder
    assert "link.textContent = address;" in builder
    assert script.count(".href") == 1
    assert 'setAttribute("href"' not in script
    assert "location" not in script
    assert "window.open" not in script


def test_script_writes_every_value_as_text() -> None:
    script = _script()
    assert "textContent" in script
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script
    # The only attribute given a value from the data is one checked against the known verdicts.
    assert re.findall(r"setAttribute\(\"([a-z-]+)\"", script) == ["role", "role"]
    assert script.count(".dataset.verdict = ") == 1
    assert script.count('.dataset.differs = "true"') == 2


def test_page_reports_a_survey_it_cannot_load() -> None:
    show = _named_function(_script(), "showSurvey")
    assert "catch (_error)" in show
    assert "The stored survey could not be loaded." in show
    assert "status.hidden = false;" in show


def test_page_without_scripts_shows_the_rule_and_a_link_to_the_data(
    published: WebsiteSurvey,
) -> None:
    page = " ".join(_page().split())
    noscript = page[page.index("<noscript>") : page.index("</noscript>")]
    assert '<a href="data/survey.json">the survey data file</a>' in noscript
    assert "README.md#pilot-survey-of-deployed-contracts" in noscript
    selection = published.selection
    rule = (
        f"the {selection.addresses} addresses with code that were sent the most transactions in "
        f"{selection.blocks_sampled} blocks of Ethereum mainnet, every {selection.step}th block "
        f"ending at block {selection.last_block:,}"
    )
    assert rule in page
    assert rule in " ".join(README.read_text(encoding="utf-8").split())
    assert "An account that delegates to a contract under EIP-7702 is passed over." in page
    assert "under-represented" in page


def test_what_the_page_says_in_words_holds_for_the_rows(published: WebsiteSurvey) -> None:
    page = " ".join(_page().split())
    assert f">The {len(published.rows)} addresses</h2>" in page
    assert f"A pilot on {len(published.rows)} heavily used Ethereum contracts." in page
    entry_points = [row for row in published.rows if row.name == "EntryPoint"]
    assert "The three ERC-4337 EntryPoint contracts on the list are here." in page
    undetermined = page[page.index("<h2>Undetermined</h2>") :]
    undetermined = undetermined[: undetermined.index("</article>")]
    assert "The three ERC-4337 EntryPoint contracts on the list are here." in undetermined
    assert len(entry_points) == 3
    assert {row.verdict for row in entry_points} == {Verdict.UNDETERMINED}
    assert {row.reading_agrees for row in entry_points} == {True}
    none_reached = page[page.index("<h2>No signature check reached</h2>") :]
    assert "EntryPoint" not in none_reached[: none_reached.index("</article>")]
    # The two groups of key-only paths, and the contract the page names in each case.
    every = 'In <span data-fill="key-only-every">–</span> of these addresses every signature'
    assert f"{every} check the contract reaches is of that kind." in page
    assert 'In the other <span data-fill="key-only-some">–</span>, a key-only check stands' in page
    assert 'In <span data-fill="key-only-every">–</span> of them every reached check is' in page
    key_only = [row for row in published.rows if row.verdict == Verdict.KEY_ONLY_PATH]
    counts = published.key_only
    assert (counts.every_check, counts.some_checks) == (2, 3)
    assert counts.every_check + counts.some_checks == len(key_only) == 5
    settled = "stands beside one that a contract signer can pass or that the scanner could not"
    assert f"{settled} settle. The table says which for each address." in " ".join(page.split())
    assert "In the 1inch router they are: <code>fillOrder</code> recovers the maker's key" in page
    assert "<code>fillContractOrder</code>, serves a maker that is a contract." in page
    (router,) = [row for row in published.rows if row.name == "AggregationRouterV6"]
    assert (router.verdict, router.key_only) == (Verdict.KEY_ONLY_PATH, KeyOnlyScope.SOME_CHECKS)
    assert SignerSupport.CONTRACT_ONLY in {count.answer for count in router.answers}
    assert "In PrioUpdateRegistry they are not:" in page
    (registry,) = [row for row in published.rows if row.name == "PrioUpdateRegistry"]
    assert registry.key_only == KeyOnlyScope.SOME_CHECKS
    notes = {label.rank: label.note for label in load_verdict_labels().labels}
    assert "fillContractOrder" in notes[router.rank]
    assert "different parties" in notes[registry.rank]
    assert "The scanner does not say whether the two checks are for the same party." in page
    assert "Neither group says a contract account is shut out." in page
    assert "the scanner does not look for one" in page
    assert "It does not say a contract account is shut out" not in page
    assert "The survey was run five times, and the verdicts on this page are from the fifth" in page
    assert "The survey was run four times" not in page
    assert "The survey was run twice." not in page
    assert "The survey was run three times" not in page
    assert "Nobody independent has checked them." in page
    assert "Whole verdicts are checked below." in page
    assert "These readers are AI models too" in page
    assert "says nothing about other contracts" in page
    # What the page says the scanner has no pattern for is behind differences in the data.
    differing = {(d.contract, d.read) for d in published.verdict_check.differences}
    assert "an ERC-4337 account being asked through" not in page
    assert "EntryPoint" not in {contract for contract, _read in differing}
    assert "an account that hands its check to a plugin or a module" in page
    assert ("SingleOwnerMSCA", ReaderLabel.FORWARDED_ONLY) in differing
    assert "a <code>permit</code> passed on as raw calldata" in page
    assert ("UniversalRouter", ReaderLabel.FORWARDED_ONLY) in differing
    # A forwarding fallback is no longer among them: it is seen, and the code behind it is not read.
    assert "a proxy that keeps its implementation in a storage slot of its own" not in page
    assert "OwnedProxy" not in {contract for contract, _read in differing}
    assert "It sees a fallback function that hands calls to other code" in page
    assert "it reads that code only when Sourcify names it as an implementation" in page
    assert ("Bot", ReaderLabel.NO_SIGNATURE_CHECK) in differing
    unread = {row.rank: row for row in published.rows if row.code_not_scanned}
    assert {rank for rank, row in unread.items() if not row.unscanned_implementations} == {5, 37}
    assert [(unread[rank].name, unread[rank].verdict) for rank in (5, 37)] == [
        ("OwnedProxy", Verdict.UNDETERMINED),
        ("Bot", Verdict.UNDETERMINED),
    ]
    assert (unread[5].reading_agrees, unread[37].reading_agrees) == (True, False)
    assert "as OwnedProxy and the Bot at rank 37 do" in page
    assert "One has gone the other way: the Bot at rank 37" in page
    assert "those three verdicts are among the differences above" not in page
    assert "the readers' rules count the key branch as a key-only path" in page
    assert ("GPv2Settlement", ReaderLabel.KEY_ONLY_PATH) in differing
    assert "Both readers are AI models" in page
    # The limit the page says the second run's checks found is behind what they differed on.
    assert "which the scanner read as accepting either" in page
    assert "the figures on this page are from before that change" not in page
    assert "This check was made on the second of five runs" in page
    assert "<p>Where the scanner and the reader differed:</p>" in page
    assert {difference.found for difference in published.check.differences} == {
        SignerSupport.KEY_OR_CONTRACT
    }
    assert [difference.contract for difference in published.check.differences] == [
        "PrioUpdateRegistry"
    ]
    # The addresses the page names as moved are the ones that moved, and they now agree.
    assert published.second_run.verdicts_changed == 6
    (moved,) = [row for row in published.rows if row.name == "PrioUpdateRegistry"]
    assert (moved.verdict, moved.reading_agrees) == (Verdict.KEY_ONLY_PATH, True)
    assert (
        "Five have come to agree since: PrioUpdateRegistry, the three ERC-4337 EntryPoints and "
        "OwnedProxy." in page
    )
    assert "Four have moved since" not in page
    assert "<p>Where the reading and the verdict differ:</p>" in page
    assert "PrioUpdateRegistry" not in {d.contract for d in published.verdict_check.differences}
    second = load_survey(SECOND_RESULTS_PATH)
    assert second.records[moved.rank - 1].verdict == Verdict.CONTRACT_SIGNERS_ACCEPTED
    moved_ranks = [
        then.rank
        for then, now in zip(second.records, load_survey().records, strict=True)
        if then.verdict != now.verdict
    ]
    assert moved_ranks == [4, 5, 17, 18, 26, 37]
    fourth = load_survey(FOURTH_RESULTS_PATH)
    assert [
        then.rank
        for then, now in zip(fourth.records, load_survey().records, strict=True)
        if then.verdict != now.verdict
    ] == [5, 37]
    assert "The fourth run reported no signature check for two contracts whose fallback" in page
    assert [row.rank for row in entry_points] == [4, 17, 26]
    third = load_survey(THIRD_RESULTS_PATH)
    changed = sum(
        1
        for then, now in zip(second.records, third.records, strict=True)
        for before, after in zip(
            (sink for contract in then.contracts for sink in contract.sinks),
            (sink for contract in now.contracts for sink in contract.sinks),
            strict=True,
        )
        if before.signer_support != after.signer_support
    )
    assert changed == 6
    assert "and the answers of six lines" in page
    assert "The first three runs found the same lines in the same sources." in page
    assert "The third run still reported no signature check for the three ERC-4337" in page
    assert {record.verdict for record in third.records if record.rank in (4, 17, 26)} == {
        Verdict.NO_SIGNATURE_CHECK
    }
    # No row is marked as differing from a line label, and the page no longer says one is.
    assert sum(row.differing for row in published.rows) == 0
    assert "marked as differing in the table" not in page
    assert "only by the names of the two signers" in page
    assert page.count("not a measurement") == 4
    assert "with the readers' answers known, so that gain is not a measurement" in page


def test_page_links_to_the_related_work_the_readme_names() -> None:
    page = _page()
    readme = README.read_text(encoding="utf-8")
    for link in ("https://defillama.com/quantum-readiness", "https://github.com/ZKNoxHQ/PQbeat"):
        assert f'href="{link}"' in page
        assert link in readme


def test_table_keeps_its_meaning_when_a_narrow_screen_lays_it_out_as_blocks() -> None:
    page = _page()
    assert page.count('role="columnheader"') == 4
    assert '<tbody id="survey-rows" role="rowgroup">' in page
    script = _script()
    assert 'td.setAttribute("role", "cell");' in _named_function(script, "cell")
    assert 'line.setAttribute("role", "row");' in _named_function(script, "showRows")
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    narrow = css[css.index("@media (max-width: 700px)") :]
    narrow = narrow[: narrow.index("\n}\n")]
    assert ".survey-table tbody tr {\n    display: grid;" in narrow
    # The headings are hidden from sight on a narrow screen, not removed.
    assert "clip-path: inset(50%);" in narrow
    assert "thead {\n    display: none" not in narrow


# --- Code that was not scanned (#173, #175) -------------------------------------------------------


def test_each_row_says_whether_the_address_runs_code_that_was_not_scanned(
    published: WebsiteSurvey,
) -> None:
    survey = load_survey()
    for row, record in zip(published.rows, survey.records, strict=True):
        assert row.code_not_scanned is record.code_not_scanned
        assert row.unscanned_implementations == len(record.unscanned)
        if row.unscanned_implementations:
            assert row.code_not_scanned is True
        if row.code_not_scanned:
            assert row.verdict in (Verdict.UNDETERMINED, Verdict.KEY_ONLY_PATH)
    unread = [row.rank for row in published.rows if row.code_not_scanned]
    assert unread == [5, 19, 27, 37]
    assert [row.rank for row in published.rows if row.unscanned_implementations] == [19, 27]
    # No verdict of "no signature check" or "accepts a contract" stands on code that was not read.
    for verdict in (Verdict.NO_SIGNATURE_CHECK, Verdict.CONTRACT_SIGNERS_ACCEPTED):
        assert not [
            row for row in published.rows if row.verdict == verdict and row.code_not_scanned
        ]


def test_row_must_say_whether_code_was_not_scanned(payload: dict[str, Any]) -> None:
    row = dict(payload["rows"][4])
    assert SurveyRow.model_validate(row).code_not_scanned is True
    assert SurveyRow.model_validate_json(SurveyRow.model_validate(row).model_dump_json()) == (
        SurveyRow.model_validate(row)
    )
    del row["code_not_scanned"]
    with pytest.raises(ValidationError, match="code_not_scanned"):
        SurveyRow.model_validate(row)
    with pytest.raises(ValidationError, match="forwards_calls"):
        SurveyRow.model_validate({**payload["rows"][4], "forwards_calls": True})


@pytest.mark.parametrize(
    ("verdict", "accepted"),
    [
        ("UNDETERMINED", True),
        ("KEY_ONLY_PATH", True),
        ("NO_SIGNATURE_CHECK", False),
        ("CONTRACT_SIGNERS_ACCEPTED", False),
    ],
)
def test_row_that_runs_code_not_scanned_takes_only_two_verdicts(
    payload: dict[str, Any], verdict: str, accepted: bool
) -> None:
    answers = {
        "UNDETERMINED": [],
        "KEY_ONLY_PATH": [{"answer": "KEY_ONLY", "lines": 1}],
        "NO_SIGNATURE_CHECK": [],
        "CONTRACT_SIGNERS_ACCEPTED": [{"answer": "CONTRACT_ONLY", "lines": 1}],
    }[verdict]
    row = {
        **payload["rows"][4],
        "verdict": verdict,
        "answers": answers,
        "key_only": "SOME_CHECKS" if verdict == "KEY_ONLY_PATH" else None,
        "read": "SOURCE_MISSING",
        "reading_agrees": verdict == "UNDETERMINED",
    }
    if accepted:
        assert SurveyRow.model_validate(row).code_not_scanned is True
    else:
        with pytest.raises(ValidationError, match="has no such verdict"):
            SurveyRow.model_validate(row)
    if verdict == "KEY_ONLY_PATH":
        with pytest.raises(ValidationError, match="key_only does not follow from the verdict"):
            SurveyRow.model_validate({**row, "key_only": "EVERY_CHECK"})


def test_script_says_when_a_row_hands_calls_to_code_that_was_not_scanned() -> None:
    script = (WEBSITE / "survey.js").read_text(encoding="utf-8")
    function = script[script.index("function answersText(row)") :]
    function = function[: function.index("\n}\n")]
    assert 'parts.push("implementation not scanned");' in function
    assert "} else if (row.code_not_scanned === true) {" in function
    assert 'parts.push("hands calls to code that was not scanned");' in function
    # An implementation that was not scanned is said first, and the two are never both said.
    assert function.index("implementation not scanned") < function.index("hands calls to code")
    assert function.count("parts.push(") == 2
    # The value is compared with true, so a string or a number from the file shows nothing.
    assert "row.code_not_scanned)" not in function
