"""Tests for the comparison of two runs of the survey, and the workflow that makes one."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from evals import survey_track
from evals.survey_track import (
    CAUSE_HEADINGS,
    DEFAULT_BEFORE,
    ISSUE_LABEL,
    ISSUE_TITLE,
    MAX_NAME_CHARS,
    AddressChange,
    Cause,
    Tracking,
    TrackingError,
    compare_records,
    compare_surveys,
    describe_change,
    format_issue,
    format_report,
    main,
    read_survey,
    same_answers,
)

from deployed.survey import (
    Status,
    Survey,
    SurveyedContract,
    SurveyRecord,
    UnscannedImplementation,
    Verdict,
    summarise,
    verdict_of,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SURVEY_DIR = REPO_ROOT / "evals" / "survey"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "survey-tracking.yml"
FIRST_CHECK = SURVEY_DIR / "tracking" / "2026-12-22.json"
FIRST_CHECK_SHA256 = "0c01d639a508ef174b9a052ca7ba9ccabce0c04ffa85325e23af45eca145bba6"
DAY = "2027-01-01"
OTHER = "0x" + "ab" * 20
THIRD = "0x" + "cd" * 20
DIGEST = "f" * 64


@pytest.fixture(scope="module")
def stored() -> Survey:
    return read_survey(DEFAULT_BEFORE)


def with_record(survey: Survey, rank: int, **changes: Any) -> Survey:
    """``survey`` with one record changed, and its verdict and the summary worked out again."""
    records = list(survey.records)
    data = records[rank - 1].model_dump()
    data.update(changes)
    contracts = [SurveyedContract.model_validate(item) for item in data["contracts"]]
    unscanned = [UnscannedImplementation.model_validate(item) for item in data["unscanned"]]
    data["verdict"] = verdict_of(contracts, unscanned)
    records[rank - 1] = SurveyRecord.model_validate(data)
    return Survey(selection=survey.selection, records=records, summary=summarise(records))


def with_contract(survey: Survey, rank: int, place: int, **changes: Any) -> Survey:
    """``survey`` with one contract of one record changed."""
    contracts = [item.model_dump() for item in survey.records[rank - 1].contracts]
    contracts[place].update(changes)
    return with_record(survey, rank, contracts=contracts)


def with_sink(survey: Survey, rank: int, place: int, number: int, **changes: Any) -> Survey:
    """``survey`` with one sink of one contract changed."""
    sinks = [item.model_dump() for item in survey.records[rank - 1].contracts[place].sinks]
    sinks[number].update(changes)
    return with_contract(survey, rank, place, sinks=sinks)


def rank_where(survey: Survey, wanted: Any) -> int:
    return next(record.rank for record in survey.records if wanted(record))


def one_change(before: Survey, after: Survey) -> AddressChange:
    tracking = compare_surveys(before, after)
    (change,) = tracking.changes
    return change


# --- Nothing changed ---------------------------------------------------------------------


def test_a_run_compared_with_itself_has_no_change(stored: Survey) -> None:
    tracking = compare_surveys(stored, stored)
    assert tracking == Tracking(
        addresses=50,
        changes=(),
        verdicts_before=dict(stored.summary.verdicts),
        verdicts_after=dict(stored.summary.verdicts),
    )
    assert tracking.noteworthy == ()


def test_a_note_is_not_compared(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.contracts and record.contracts[0].sinks)
    after = with_sink(stored, rank, 0, 0, note="Another sentence.")
    assert after != stored
    assert compare_surveys(stored, after).changes == ()


def test_an_order_one_run_did_not_read_is_not_compared(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.contracts and record.contracts[0].sinks)
    assert stored.records[rank - 1].contracts[0].sinks[0].order.value == "NOT_READ"
    read = with_sink(stored, rank, 0, 0, order="KEY_FIRST")
    assert compare_surveys(stored, read).changes == ()
    assert compare_surveys(read, stored).changes == ()


def test_an_order_both_runs_read_is_compared(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.contracts and record.contracts[0].sinks)
    one = with_sink(stored, rank, 0, 0, order="KEY_FIRST")
    other = with_sink(stored, rank, 0, 0, order="CODE_FIRST")
    change = one_change(one, other)
    assert change.cause is Cause.SCANNER
    assert change.answers_changed == (stored.records[rank - 1].address,)
    assert change.noteworthy is False


def test_the_order_of_sinks_in_the_file_is_not_compared(stored: Survey) -> None:
    rank = rank_where(
        stored, lambda record: record.contracts and len(record.contracts[0].sinks) >= 2
    )
    sinks = [item.model_dump() for item in stored.records[rank - 1].contracts[0].sinks]
    after = with_contract(stored, rank, 0, sinks=list(reversed(sinks)))
    assert compare_surveys(stored, after).changes == ()


# --- What is published changed -----------------------------------------------------------


def test_other_published_sources_are_a_published_change(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.status is Status.SCANNED)
    record = stored.records[rank - 1]
    change = one_change(stored, with_contract(stored, rank, 0, sources_digest=DIGEST))
    assert change == AddressChange(
        rank=rank,
        address=record.address,
        name=record.contracts[0].name,
        cause=Cause.PUBLISHED,
        sources_changed=(record.address,),
    )
    assert change.noteworthy is True


def test_answers_that_differ_with_other_sources_are_not_laid_to_the_scanner(
    stored: Survey,
) -> None:
    rank = rank_where(stored, lambda record: record.contracts and record.contracts[0].sinks)
    after = with_contract(stored, rank, 0, sources_digest=DIGEST, sinks=[])
    change = compare_records(stored.records[rank - 1], after.records[rank - 1])
    assert change is not None
    assert change.cause is Cause.PUBLISHED
    assert change.sources_changed == (stored.records[rank - 1].address,)
    assert change.answers_changed == ()


def test_another_implementation_is_a_published_change(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: len(record.contracts) == 2)
    record = stored.records[rank - 1]
    old = record.contracts[1].address
    change = one_change(stored, with_contract(stored, rank, 1, address=OTHER))
    assert change.cause is Cause.PUBLISHED
    assert change.implementations_added == (OTHER,)
    assert change.implementations_removed == (old,)
    assert change.sources_changed == () and change.answers_changed == ()
    assert change.noteworthy is True


def test_an_implementation_that_is_no_longer_named_is_a_published_change(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: len(record.contracts) == 2)
    record = stored.records[rank - 1]
    contracts = [record.contracts[0].model_dump()]
    change = one_change(stored, with_record(stored, rank, contracts=contracts))
    assert change.cause is Cause.PUBLISHED
    assert change.implementations_removed == (record.contracts[1].address,)
    assert change.implementations_added == ()


def test_losing_verification_is_a_published_change(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.verdict is Verdict.KEY_ONLY_PATH)
    record = stored.records[rank - 1]
    after = with_record(stored, rank, status="NOT_VERIFIED", contracts=[], unscanned=[])
    change = one_change(stored, after)
    assert change.cause is Cause.PUBLISHED
    assert change.status == (Status.SCANNED, Status.NOT_VERIFIED)
    assert change.verdict == (Verdict.KEY_ONLY_PATH, Verdict.NOT_SCANNED)
    assert change.name == record.contracts[0].name
    # The address itself is not one of its implementations.
    assert change.implementations_removed == () and change.implementations_added == ()
    back = one_change(after, stored)
    assert back.status == (Status.NOT_VERIFIED, Status.SCANNED)
    assert back.verdict == (Verdict.NOT_SCANNED, Verdict.KEY_ONLY_PATH)
    assert back.cause is Cause.PUBLISHED and back.noteworthy
    assert back.name == record.contracts[0].name
    assert back.implementations_removed == () and back.implementations_added == ()


def test_a_status_that_changes_with_the_same_verdict_is_still_a_change(stored: Survey) -> None:
    """Not verified and not usable both read NOT_SCANNED, so only the status differs."""
    rank = rank_where(stored, lambda record: record.status is Status.NOT_VERIFIED)
    after = with_record(stored, rank, status="NOT_USABLE")
    change = one_change(stored, after)
    assert change == AddressChange(
        rank=rank,
        address=stored.records[rank - 1].address,
        name="",
        cause=Cause.EITHER,
        status=(Status.NOT_VERIFIED, Status.NOT_USABLE),
    )
    assert change.verdict is None
    assert change.noteworthy is True
    assert describe_change(change) == (
        f"- Rank {rank}, `{change.address}`: status `NOT_VERIFIED` to `NOT_USABLE`."
    )


def test_source_the_scanner_could_not_use_may_be_either_cause(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.status is Status.NOT_USABLE)
    donor = stored.records[rank_where(stored, lambda record: len(record.contracts) == 1) - 1]
    contract = {**donor.contracts[0].model_dump(), "address": stored.records[rank - 1].address}
    after = with_record(stored, rank, status="SCANNED", contracts=[contract])
    change = one_change(stored, after)
    assert change.cause is Cause.EITHER
    assert change.status == (Status.NOT_USABLE, Status.SCANNED)
    assert change.noteworthy is True
    assert one_change(after, stored).cause is Cause.EITHER


def test_an_unscanned_implementation_with_another_status(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: len(record.contracts) == 1 and not record.unscanned)
    unverified = with_record(stored, rank, unscanned=[{"address": OTHER, "status": "NOT_VERIFIED"}])
    unusable = with_record(stored, rank, unscanned=[{"address": OTHER, "status": "NOT_USABLE"}])
    added = compare_records(stored.records[rank - 1], unverified.records[rank - 1])
    assert added is not None
    assert added.cause is Cause.PUBLISHED and added.implementations_added == (OTHER,)
    moved = compare_records(unverified.records[rank - 1], unusable.records[rank - 1])
    assert moved is not None
    assert moved.cause is Cause.EITHER
    assert moved.implementations_added == () and moved.implementations_removed == ()
    assert "an implementation that was not scanned has another status" in describe_change(moved)


def test_an_implementation_that_gains_verified_source_is_a_published_change(
    stored: Survey,
) -> None:
    rank = rank_where(stored, lambda record: len(record.contracts) == 2)
    record = stored.records[rank - 1]
    implementation = record.contracts[1]
    before = with_record(
        stored,
        rank,
        contracts=[record.contracts[0].model_dump()],
        unscanned=[{"address": implementation.address, "status": "NOT_VERIFIED"}],
    )
    change = compare_records(before.records[rank - 1], record)
    assert change is not None
    assert change.cause is Cause.PUBLISHED
    assert change.implementations_added == () and change.implementations_removed == ()
    unusable = with_record(
        stored,
        rank,
        contracts=[record.contracts[0].model_dump()],
        unscanned=[{"address": implementation.address, "status": "NOT_USABLE"}],
    )
    either = compare_records(unusable.records[rank - 1], record)
    assert either is not None and either.cause is Cause.EITHER


# --- The scanner answers differently -----------------------------------------------------


def test_another_answer_for_the_same_sources_is_laid_to_the_scanner(stored: Survey) -> None:
    rank = rank_where(stored, lambda record: record.verdict is Verdict.KEY_ONLY_PATH)
    record = stored.records[rank - 1]
    sinks = [
        {**sink.model_dump(), "signer_support": "KEY_OR_CONTRACT"}
        for sink in record.contracts[0].sinks
    ]
    change = one_change(stored, with_contract(stored, rank, 0, sinks=sinks))
    assert change.cause is Cause.SCANNER
    assert change.answers_changed == (record.address,)
    assert change.verdict is not None and change.verdict[0] is Verdict.KEY_ONLY_PATH
    assert change.noteworthy is True


@pytest.mark.parametrize(
    "changes",
    [
        {"line": 999_999},
        {"pattern": "anotherPattern"},
        {"source": "Another.sol"},
    ],
)
def test_a_sink_in_another_place_is_another_answer(stored: Survey, changes: dict[str, Any]) -> None:
    rank = rank_where(stored, lambda record: record.contracts and record.contracts[0].sinks)
    change = one_change(stored, with_sink(stored, rank, 0, 0, **changes))
    assert change.cause is Cause.SCANNER
    assert change.verdict is None
    assert change.noteworthy is False


def test_a_sink_more_or_less_is_another_answer(stored: Survey) -> None:
    rank = rank_where(
        stored, lambda record: record.contracts and len(record.contracts[0].sinks) >= 2
    )
    record = stored.records[rank - 1]
    sinks = [item.model_dump() for item in record.contracts[0].sinks]
    fewer = with_contract(stored, rank, 0, sinks=sinks[:-1])
    assert same_answers(record.contracts[0], fewer.records[rank - 1].contracts[0]) is False
    assert same_answers(record.contracts[0], record.contracts[0]) is True


@pytest.mark.parametrize("flag", ["entry_points_found", "forwards_calls"])
def test_what_the_scanner_found_of_the_contract_is_part_of_its_answer(
    stored: Survey, flag: str
) -> None:
    rank = rank_where(stored, lambda record: len(record.contracts) == 1)
    record = stored.records[rank - 1]
    value = not getattr(record.contracts[0], flag)
    change = one_change(stored, with_contract(stored, rank, 0, **{flag: value}))
    assert change.cause is Cause.SCANNER
    assert change.answers_changed == (record.address,)


def test_how_many_sources_were_scanned_is_part_of_the_answer(stored: Survey) -> None:
    rank = rank_where(
        stored, lambda record: record.contracts and record.contracts[0].sources_scanned >= 2
    )
    scanned = stored.records[rank - 1].contracts[0].sources_scanned
    change = one_change(stored, with_contract(stored, rank, 0, sources_scanned=scanned - 1))
    assert change.cause is Cause.SCANNER


# --- Runs that cannot be compared --------------------------------------------------------


def test_runs_of_other_selections_are_refused(stored: Survey) -> None:
    first = read_survey(SURVEY_DIR / "first_run" / "results.json")
    assert first.selection == stored.selection
    selection = stored.selection.model_copy(update={"skipped_without_code": 99})
    other = Survey(selection=selection, records=stored.records, summary=stored.summary)
    with pytest.raises(TrackingError, match="not of the same selection"):
        compare_surveys(stored, other)


def test_records_of_other_addresses_are_refused(stored: Survey) -> None:
    with pytest.raises(TrackingError, match="not of the same address"):
        compare_records(stored.records[0], stored.records[1])


def test_read_survey_reports_a_missing_file_without_its_directory(tmp_path: Path) -> None:
    with pytest.raises(TrackingError) as caught:
        read_survey(tmp_path / "none.json")
    assert str(caught.value) == "none.json cannot be read: FileNotFoundError"
    assert str(tmp_path) not in str(caught.value)


@pytest.mark.parametrize("text", ["", "not json", "[]", "{}", '{"selection": 1}'])
def test_read_survey_reports_a_file_that_is_not_a_survey(tmp_path: Path, text: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(TrackingError, match=r"^bad\.json is not a survey: \d+ problems found$"):
        read_survey(path)


def test_read_survey_refuses_a_file_that_is_too_large(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "big.json"
    path.write_text("x" * 65, encoding="utf-8")
    monkeypatch.setattr(survey_track, "MAX_SURVEY_FILE_BYTES", 64)
    with pytest.raises(TrackingError, match=r"^big\.json is larger than 64 bytes$"):
        read_survey(path)
    path.write_text("x" * 64, encoding="utf-8")
    with pytest.raises(TrackingError, match="is not a survey"):
        read_survey(path)


def test_a_survey_with_a_name_that_is_not_an_identifier_is_refused(
    tmp_path: Path, stored: Survey
) -> None:
    """A name is text from a stranger. Only an identifier is ever read into a report."""
    data = json.loads(DEFAULT_BEFORE.read_text(encoding="utf-8"))
    scanned = next(record for record in data["records"] if record["contracts"])
    for name in ["<img src=x>", "a`b", "@someone", "[x](http://x)", "two words", "a\nb", ""]:
        scanned["contracts"][0]["name"] = name
        path = tmp_path / "hostile.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(TrackingError, match="is not a survey"):
            read_survey(path)


# --- The stored runs ---------------------------------------------------------------------


def test_the_fifth_run_against_the_fourth(stored: Survey) -> None:
    """Between those two runs only the scanner changed, and two verdicts with it (#193)."""
    fourth = read_survey(SURVEY_DIR / "fourth_run" / "results.json")
    tracking = compare_surveys(fourth, stored)
    assert len(tracking.changes) == 10
    assert {change.cause for change in tracking.changes} == {Cause.SCANNER}
    assert [(change.rank, change.name, change.verdict) for change in tracking.noteworthy] == [
        (5, "OwnedProxy", (Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED)),
        (37, "Bot", (Verdict.NO_SIGNATURE_CHECK, Verdict.UNDETERMINED)),
    ]
    assert tracking.verdicts_before[Verdict.NO_SIGNATURE_CHECK] == 17
    assert tracking.verdicts_after[Verdict.NO_SIGNATURE_CHECK] == 15
    assert [change.rank for change in tracking.changes] == sorted(
        change.rank for change in tracking.changes
    )


def test_every_stored_run_can_be_compared_with_the_current_one(stored: Survey) -> None:
    for name in ("first_run", "second_run", "third_run", "fourth_run"):
        earlier = read_survey(SURVEY_DIR / name / "results.json")
        tracking = compare_surveys(earlier, stored)
        assert tracking.addresses == 50
        assert all(change.cause is Cause.SCANNER for change in tracking.changes), name
        assert tracking.changes, name


# --- The first read ----------------------------------------------------------------------


def test_the_first_read_found_no_change(stored: Survey) -> None:
    fresh = read_survey(FIRST_CHECK)
    assert compare_surveys(stored, fresh).changes == ()
    assert compare_surveys(fresh, stored).changes == ()
    assert fresh.summary.verdicts == stored.summary.verdicts


def test_the_first_read_differs_from_the_stored_run_as_a_file(stored: Survey) -> None:
    """Which is why the comparison leaves notes and unread orders out."""
    fresh = read_survey(FIRST_CHECK)
    differing = [
        one.rank for one, other in zip(stored.records, fresh.records, strict=True) if one != other
    ]
    assert len(differing) == 11
    orders = {
        sink.order.value
        for record in fresh.records
        for contract in record.contracts
        for sink in contract.sinks
    }
    assert orders == {"NOT_READ", "KEY_FIRST", "CODE_FIRST"}
    assert {
        sink.order.value
        for record in stored.records
        for contract in record.contracts
        for sink in contract.sinks
    } == {"NOT_READ"}


def test_the_first_read_is_kept_as_it_was_written() -> None:
    data = FIRST_CHECK.read_bytes()
    assert hashlib.sha256(data).hexdigest() == FIRST_CHECK_SHA256
    text = data.decode("utf-8")
    assert "/Users/" not in text and "/home/" not in text and str(Path.home()) not in text
    assert sorted(path.name for path in FIRST_CHECK.parent.iterdir()) == ["2026-12-22.json"]


def test_readme_says_what_the_tracker_does_and_found(stored: Survey) -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("**Tracking.**")
    part = readme[start : readme.index("**Related work.**", start)]
    assert "(`.github/workflows/survey-tracking.yml`)" in part and WORKFLOW.is_file()
    assert "(`evals/survey_track.py`)" in part
    assert "reads the same 50 addresses again on the first day of each month" in part
    assert len(stored.records) == 50
    fresh = read_survey(FIRST_CHECK)
    assert (
        "The first read, on 22 December 2026 (`evals/survey/tracking/2026-12-22.json`), found "
        f"no change at any of the {len(fresh.records)} addresses since the fifth run." in part
    )
    differing = sum(one != other for one, other in zip(stored.records, fresh.records, strict=True))
    assert f"The two runs still differ in {differing} of their records" in part
    assert "It makes no model call and changes nothing in the repository" in part
    assert "opens an issue when what is published changed or a verdict did" in part
    assert "python evals/survey_track.py --after new.json" in part
    assert "no activity for 60 days" in part


# --- The report --------------------------------------------------------------------------


def test_report_of_no_change(stored: Survey) -> None:
    report = format_report(
        compare_surveys(stored, stored), today=DAY, before_name="evals/survey/results.json"
    )
    assert report.splitlines()[0] == f"### Survey tracking, {DAY}"
    assert (
        "The 50 surveyed addresses were read again from Sourcify and compared with "
        "`evals/survey/results.json`." in report
    )
    assert "Nothing changed at any of the 50 addresses." in report
    assert "####" not in report
    for verdict in Verdict:
        count = stored.summary.verdicts[verdict]
        assert f"| `{verdict.value}` | {count} | {count} |" in report
    assert report.endswith("|\n")


def test_report_of_changes_groups_them_by_cause(stored: Survey) -> None:
    fourth = read_survey(SURVEY_DIR / "fourth_run" / "results.json")
    published_rank = rank_where(stored, lambda record: len(record.contracts) == 2)
    after = with_contract(stored, published_rank, 1, address=OTHER)
    report = format_report(compare_surveys(fourth, after), today=DAY, before_name="fourth")
    headings = [line for line in report.splitlines() if line.startswith("#### ")]
    assert headings[0] == "#### What is published for the address changed (1)"
    assert headings[1].startswith(
        "#### The same published sources, and the scanner answers differently ("
    )
    assert "addresses differ, and 3 of those need a look" in report
    assert "| `NO_SIGNATURE_CHECK` | 17 | 15 |" in report
    assert (
        "- Rank 5, `0x278d858f05b94576c1e6f73285886876ff6ef8d2` (`OwnedProxy`): verdict "
        "`NO_SIGNATURE_CHECK` to `UNDETERMINED`; answers for "
        "`0x278d858f05b94576c1e6f73285886876ff6ef8d2` differ." in report
    )
    assert f"implementation `{OTHER}` added" in report


def test_every_cause_has_a_heading() -> None:
    assert set(CAUSE_HEADINGS) == set(Cause)
    assert list(CAUSE_HEADINGS)[-1] is Cause.SCANNER
    assert len(set(CAUSE_HEADINGS.values())) == len(Cause)


def test_a_change_is_described_in_one_line() -> None:
    change = AddressChange(
        rank=7,
        address=OTHER,
        name="Router",
        cause=Cause.PUBLISHED,
        status=(Status.NOT_VERIFIED, Status.SCANNED),
        verdict=(Verdict.NOT_SCANNED, Verdict.KEY_ONLY_PATH),
        implementations_added=(THIRD,),
        implementations_removed=(OTHER,),
        sources_changed=(OTHER,),
        answers_changed=(THIRD,),
    )
    assert describe_change(change) == (
        f"- Rank 7, `{OTHER}` (`Router`): status `NOT_VERIFIED` to `SCANNED`; verdict "
        f"`NOT_SCANNED` to `KEY_ONLY_PATH`; implementation `{THIRD}` added; implementation "
        f"`{OTHER}` removed; published sources of `{OTHER}` changed; answers for `{THIRD}` "
        "differ."
    )


def test_a_change_with_no_name_and_a_long_name() -> None:
    bare = AddressChange(rank=1, address=OTHER, name="", cause=Cause.PUBLISHED)
    assert describe_change(bare).startswith(f"- Rank 1, `{OTHER}`: ")
    long_name = "N" * (MAX_NAME_CHARS + 1)
    cut = describe_change(
        AddressChange(rank=1, address=OTHER, name=long_name, cause=Cause.PUBLISHED)
    )
    assert f"(`{'N' * MAX_NAME_CHARS}...`)" in cut
    kept = describe_change(
        AddressChange(rank=1, address=OTHER, name="N" * MAX_NAME_CHARS, cause=Cause.PUBLISHED)
    )
    assert f"(`{'N' * MAX_NAME_CHARS}`)" in kept


def test_a_report_holds_no_source_name_and_only_plain_characters(stored: Survey) -> None:
    """A source name can be a path on someone's machine, and a report is posted in public."""
    first = read_survey(SURVEY_DIR / "first_run" / "results.json")
    report = format_report(compare_surveys(first, stored), today=DAY, before_name="first")
    sources = {
        sink.source
        for survey in (first, stored)
        for record in survey.records
        for contract in record.contracts
        for sink in contract.sinks
    }
    assert len(sources) > 20
    assert not [source for source in sources if source in report]
    assert ".sol" not in report
    assert re.fullmatch(r"[A-Za-z0-9_$ `|#:.,;()\n-]+", report), "an unexpected character"
    assert "@" not in report and "<" not in report and "](" not in report


def test_the_issue_has_the_three_sections_the_repository_asks_for(stored: Survey) -> None:
    report = format_report(compare_surveys(stored, stored), today=DAY, before_name="x")
    body = format_issue(report)
    sections = [line for line in body.splitlines() if line.startswith("## ")]
    assert sections == ["## Context", "## Technical Requirements", "## Acceptance Criteria"]
    assert report in body
    assert "`pytest` passes" in body
    assert "Nothing in the repository was changed by the run." in body
    assert re.fullmatch(r"chore: [a-z ]+", ISSUE_TITLE)
    assert ISSUE_LABEL in {"architecture", "scanner", "llm-pipeline", "evals", "good first issue"}


# --- The command -------------------------------------------------------------------------


def _write(path: Path, survey: Survey) -> Path:
    path.write_text(survey.model_dump_json(), encoding="utf-8")
    return path


def test_command_prints_the_report_and_writes_what_it_is_asked_to(
    tmp_path: Path, stored: Survey, capsys: pytest.CaptureFixture[str]
) -> None:
    rank = rank_where(stored, lambda record: len(record.contracts) == 2)
    after = _write(tmp_path / "after.json", with_contract(stored, rank, 1, address=OTHER))
    report, issue, output = tmp_path / "report.md", tmp_path / "issue.md", tmp_path / "out.txt"
    output.write_text("earlier=1\n", encoding="utf-8")
    code = main(
        [
            "--after",
            str(after),
            "--report",
            str(report),
            "--issue-body",
            str(issue),
            "--github-output",
            str(output),
        ],
        today=DAY,
    )
    assert code == 0
    printed = capsys.readouterr().out
    assert printed == report.read_text(encoding="utf-8")
    assert f"### Survey tracking, {DAY}" in printed
    assert "compared with `evals/survey/results.json`" in printed
    assert "1 of 50 addresses differ, and 1 of those need a look" in printed
    assert issue.read_text(encoding="utf-8") == format_issue(printed)
    assert output.read_text(encoding="utf-8") == (
        "earlier=1\nchanged=true\nnoteworthy=true\nchanged_count=1\nnoteworthy_count=1\n"
    )
    assert str(tmp_path) not in printed


def test_command_with_nothing_changed(
    tmp_path: Path, stored: Survey, capsys: pytest.CaptureFixture[str]
) -> None:
    after = _write(tmp_path / "after.json", stored)
    output = tmp_path / "out.txt"
    assert main(["--after", str(after), "--github-output", str(output)], today=DAY) == 0
    assert "Nothing changed at any of the 50 addresses." in capsys.readouterr().out
    assert output.read_text(encoding="utf-8") == (
        "changed=false\nnoteworthy=false\nchanged_count=0\nnoteworthy_count=0\n"
    )
    assert sorted(path.name for path in tmp_path.iterdir()) == ["after.json", "out.txt"]


def test_command_tells_a_change_that_needs_no_look_from_one_that_does(
    tmp_path: Path, stored: Survey
) -> None:
    rank = rank_where(stored, lambda record: record.contracts and record.contracts[0].sinks)
    after = _write(tmp_path / "after.json", with_sink(stored, rank, 0, 0, line=999_999))
    output = tmp_path / "out.txt"
    assert main(["--after", str(after), "--github-output", str(output)], today=DAY) == 0
    assert output.read_text(encoding="utf-8") == (
        "changed=true\nnoteworthy=false\nchanged_count=1\nnoteworthy_count=0\n"
    )


def test_command_names_a_baseline_outside_the_repository_by_file_name(
    tmp_path: Path, stored: Survey, capsys: pytest.CaptureFixture[str]
) -> None:
    before = _write(tmp_path / "before.json", stored)
    after = _write(tmp_path / "after.json", stored)
    assert main(["--before", str(before), "--after", str(after)], today=DAY) == 0
    printed = capsys.readouterr().out
    assert "compared with `before.json`" in printed
    assert str(tmp_path) not in printed


@pytest.mark.parametrize(
    ("before", "after", "message"),
    [
        ("missing.json", "good", "tracking failed: missing.json cannot be read"),
        ("good", "missing.json", "tracking failed: missing.json cannot be read"),
        ("bad.json", "good", "tracking failed: bad.json is not a survey"),
        ("good", "bad.json", "tracking failed: bad.json is not a survey"),
    ],
)
def test_command_reports_a_run_it_cannot_read(
    tmp_path: Path,
    stored: Survey,
    capsys: pytest.CaptureFixture[str],
    before: str,
    after: str,
    message: str,
) -> None:
    _write(tmp_path / "good", stored)
    (tmp_path / "bad.json").write_text("{}", encoding="utf-8")
    output = tmp_path / "out.txt"
    code = main(
        [
            "--before",
            str(tmp_path / before),
            "--after",
            str(tmp_path / after),
            "--github-output",
            str(output),
            "--report",
            str(tmp_path / "report.md"),
        ],
        today=DAY,
    )
    assert code == 2
    captured = capsys.readouterr()
    assert message in captured.err
    assert captured.out == ""
    assert str(tmp_path) not in captured.err
    assert not output.exists()
    assert not (tmp_path / "report.md").exists()


@pytest.mark.parametrize("day", ["1 January 2027", "2027-13-01", "", "20270101x"])
def test_command_refuses_a_date_that_is_not_a_date(
    tmp_path: Path, stored: Survey, capsys: pytest.CaptureFixture[str], day: str
) -> None:
    after = _write(tmp_path / "after.json", stored)
    assert main(["--after", str(after)], today=day) == 2
    assert "the date is written YYYY-MM-DD" in capsys.readouterr().err


def test_command_uses_the_day_it_is_run_on(
    tmp_path: Path, stored: Survey, capsys: pytest.CaptureFixture[str]
) -> None:
    after = _write(tmp_path / "after.json", stored)
    assert main(["--after", str(after)]) == 0
    assert re.match(r"### Survey tracking, \d{4}-\d{2}-\d{2}\n", capsys.readouterr().out)


def test_command_needs_the_new_run(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main([])
    assert stopped.value.code == 2
    assert "--after" in capsys.readouterr().err


def test_command_reports_a_report_it_cannot_write(
    tmp_path: Path, stored: Survey, capsys: pytest.CaptureFixture[str]
) -> None:
    after = _write(tmp_path / "after.json", stored)
    code = main(["--after", str(after), "--report", str(tmp_path / "none" / "r.md")], today=DAY)
    assert code == 2
    captured = capsys.readouterr()
    assert "a file could not be written: FileNotFoundError" in captured.err
    assert str(tmp_path) not in captured.err


# --- The module and the workflow ---------------------------------------------------------


def test_the_comparison_makes_no_network_or_model_call() -> None:
    text = (REPO_ROOT / "evals" / "survey_track.py").read_text(encoding="utf-8")
    for name in ("urllib", "http_get", "requests", "socket", "openai", "llm.", "subprocess"):
        assert name not in text, name


def _workflow() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def test_workflow_runs_monthly_and_by_hand() -> None:
    text = _workflow()
    assert re.search(r'^  schedule:\n(?:    #.*\n)*    - cron: "17 6 1 \* \*"$', text, re.MULTILINE)
    assert "  workflow_dispatch:\n" in text
    assert "pull_request" not in text and "push:" not in text


def test_workflow_can_read_the_repository_and_write_issues_and_nothing_else() -> None:
    text = _workflow()
    assert "permissions:\n  contents: read\n  issues: write\n\n" in text
    assert text.count("permissions:") == 1
    assert "secrets." not in text
    assert "git push" not in text and "git commit" not in text and "gh pr " not in text
    assert "LLM_API_KEY" not in text and "PQC_LIVE" not in text


def test_workflow_surveys_the_stored_selection_then_compares() -> None:
    text = _workflow()
    survey = text.index("python -m deployed.survey")
    compare = text.index("python evals/survey_track.py")
    issue = text.index("gh issue ")
    assert survey < compare < issue
    assert "--selection evals/survey/selection.json" in text
    assert '--out "$RUNNER_TEMP/survey.json"' in text
    assert '--after "$RUNNER_TEMP/survey.json"' in text
    assert '--github-output "$GITHUB_OUTPUT"' in text
    assert 'cat "$RUNNER_TEMP/report.md" >> "$GITHUB_STEP_SUMMARY"' in text
    assert (REPO_ROOT / "evals" / "survey" / "selection.json").is_file()


def test_workflow_opens_an_issue_only_for_a_change_that_needs_a_look() -> None:
    text = _workflow()
    step = text[text.index("      - name: Open or update the issue") :]
    assert "steps.compare.outputs.noteworthy == 'true'" in step
    assert "(github.event_name == 'schedule' || inputs.open_issue)" in step
    assert f'TITLE: "{ISSUE_TITLE}"' in step
    assert f"--label {ISSUE_LABEL}" in step
    assert step.count(f"--label {ISSUE_LABEL}") == 2
    assert 'gh issue comment "$number" --body-file "$RUNNER_TEMP/report.md"' in step
    assert 'gh issue create --title "$TITLE"' in step
    assert '--body-file "$RUNNER_TEMP/issue.md"' in step
    assert "map(select(.title == env.TITLE))" in step
    assert "GH_TOKEN: ${{ github.token }}" in step


def test_workflow_puts_no_input_into_a_shell_line() -> None:
    """An input reaches a step through its environment, never pasted into the script."""
    text = _workflow()
    lines = text.splitlines()
    inside_run = False
    indent = 0
    for line in lines:
        stripped = line.lstrip()
        depth = len(line) - len(stripped)
        if inside_run and stripped and depth <= indent:
            inside_run = False
        if stripped.startswith("run:"):
            inside_run = True
            indent = depth
            assert "${{" not in line
            continue
        if inside_run:
            assert "${{" not in line, line
    assert "BASELINE: ${{ inputs.baseline || 'evals/survey/results.json' }}" in text
    assert '--before "$BASELINE"' in text


def test_workflow_offers_only_stored_runs_as_a_baseline() -> None:
    text = _workflow()
    block = text[text.index("      baseline:") : text.index("      open_issue:")]
    options = re.findall(r"^          - (\S+)$", block, re.MULTILINE)
    assert options[0] == "evals/survey/results.json"
    assert "type: choice" in block and "default: evals/survey/results.json" in block
    assert len(options) == len(set(options)) >= 2
    for option in options:
        assert (REPO_ROOT / option).is_file(), option
        read_survey(REPO_ROOT / option)
    assert DEFAULT_BEFORE == REPO_ROOT / options[0]


def test_workflow_uses_the_actions_the_other_workflows_use() -> None:
    text = _workflow()
    used = sorted(set(re.findall(r"uses: (\S+)", text)))
    assert used == ["actions/checkout@v4", "actions/setup-python@v5", "actions/upload-artifact@v4"]
    assert "timeout-minutes: 30" in text
    assert "concurrency:\n  group: survey-tracking\n  cancel-in-progress: false\n" in text
