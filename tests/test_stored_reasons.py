"""Marking the stored reasons a check finds false. No model takes part."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from corpus.index import FindingsIndex, load_findings_index
from llm import stored_reasons
from llm.corpus_classifier import (
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    MAX_REFUSAL_CHARS,
    ClassifiedFindings,
    CorpusClassificationError,
    LocalPathError,
    PlannedSink,
    StoredClassification,
    is_plain_text,
    load_classified,
    plan_sinks,
    write_classified,
)
from llm.corpus_classifier import DEFAULT_OUTPUT as CORPUS_ANSWERS
from llm.reason import check_reason, false_statements, function_of_the_line
from llm.sample_classifier import DEFAULT_OUTPUT as SAMPLE_ANSWERS
from llm.sample_classifier import corpus_answers, plan_sample_sinks, refresh
from llm.stored_guidance import out_of_date as guidance_out_of_date
from llm.stored_guidance import stored_finding
from llm.stored_reasons import (
    is_current,
    main,
    marks_for,
    note_to_show,
    out_of_date,
    refused,
    whole_source,
    with_marks,
)
from schemas.audit_schema import MAX_SIGNER_NOTE_CHARS

REPO_ROOT = Path(__file__).resolve().parents[1]
DIGEST = "a" * 64
BELOW = "it names a function that starts below the line, which the line is not in: "
NO_SIGNATURE = "it says a signature is checked, and the line checks no account's signature"
NOTE = "Recovers the signer of a secp256k1 signature in library function tryRecover."

# The lines whose stored reason is false, by the end of the finding id, with what the
# check finds. Each was read against its file.
FALSE_ON_FINDINGS_PAGE = {
    "ECDSA.sol:148:ecrecover": BELOW + "recover",
    "SafeTransferLib.sol:583:permit": BELOW + "simplePermit2",
    "VRF.sol:298:ecrecover": NO_SIGNATURE,
    "VRF.sol:461:ecrecover": BELOW + "_linearCombination",
    "EIP712Proxy.sol:388:ECDSA.": BELOW + "_verifyRevoke",
    "EIP712Proxy.sol:429:ECDSA.": BELOW + "_verifyUnusedSignature",
}
FALSE_ON_AUDITOR_PAGE = {"ECDSA.sol:148:ecrecover": BELOW + "recover"}
# The function each of those lines is in, read from the file by hand.
FUNCTION_OF = {
    "ECDSA.sol:148:ecrecover": "tryRecover",
    "SafeTransferLib.sol:583:permit": "permit2",
    "VRF.sol:298:ecrecover": "_ecmulVerify",
    "VRF.sol:461:ecrecover": "_verifyLinearCombinationWithGenerator",
    "EIP712Proxy.sol:388:ECDSA.": "_verifyAttest",
    "EIP712Proxy.sol:429:ECDSA.": "_verifyRevoke",
}
TRUE_WITH_AN_OVERLOAD_BELOW = "WebAuthn.sol:142:P256."


def _tail(finding_id: str) -> str:
    return ":".join(finding_id.split(":")[-3:])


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


def _unmarked(stored: ClassifiedFindings) -> ClassifiedFindings:
    """Return the file as a classification run leaves it: no reason is marked."""
    return ClassifiedFindings.model_validate(
        {
            **stored.model_dump(),
            "classifications": [
                {**entry.model_dump(), "rationale_refused": "", "scanner_note": ""}
                for entry in stored.classifications
            ],
        }
    )


def _one(stored: ClassifiedFindings, tail: str) -> StoredClassification:
    (entry,) = [entry for entry in stored.classifications if _tail(entry.finding_id) == tail]
    return entry


def _sink(planned: list[PlannedSink], tail: str) -> PlannedSink:
    (item,) = [item for item in planned if _tail(item.finding_id) == tail]
    return item


# --- The stored fields -------------------------------------------------------------------


def _stored(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "finding_id": "demo:rev:Demo.sol:5:ecrecover",
        "context_sha256": DIGEST,
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "difficulty_by": "MODEL",
        "rationale": "This code uses ecrecover in the recover function.",
        "migration_guidance": "Accept a contract signer.",
        "model": "gpt-4o-mini",
        "rationale_refused": BELOW + "recover",
        "scanner_note": NOTE,
    }
    payload.update(overrides)
    return payload


def test_a_classification_with_a_refused_reason_round_trips_through_json() -> None:
    stored = StoredClassification.model_validate(_stored())
    assert StoredClassification.model_validate_json(stored.model_dump_json()) == stored
    assert (stored.rationale_refused, stored.scanner_note) == (BELOW + "recover", NOTE)
    # What the model said is kept beside it.
    assert stored.rationale == "This code uses ecrecover in the recover function."


def test_the_two_fields_may_both_be_omitted_and_are_then_empty() -> None:
    payload = _stored()
    del payload["rationale_refused"]
    del payload["scanner_note"]
    stored = StoredClassification.model_validate(payload)
    assert (stored.rationale_refused, stored.scanner_note) == ("", "")
    assert StoredClassification.model_validate_json(stored.model_dump_json()) == stored
    assert json.loads(stored.model_dump_json())["rationale_refused"] == ""


def test_the_two_fields_are_accepted_at_their_limits() -> None:
    stored = StoredClassification.model_validate(
        _stored(rationale_refused="r" * MAX_REFUSAL_CHARS, scanner_note="n" * MAX_SIGNER_NOTE_CHARS)
    )
    assert len(stored.rationale_refused) == MAX_REFUSAL_CHARS == 400
    assert len(stored.scanner_note) == MAX_SIGNER_NOTE_CHARS == 600


@pytest.mark.parametrize(
    "overrides",
    [
        # The two are given together.
        {"rationale_refused": ""},
        {"scanner_note": ""},
        # There must be a reason to refuse.
        {"rationale": ""},
        # Each is one plain line of an allowed length.
        {"rationale_refused": "r" * (MAX_REFUSAL_CHARS + 1)},
        {"scanner_note": "n" * (MAX_SIGNER_NOTE_CHARS + 1)},
        {"rationale_refused": "two\nlines"},
        {"scanner_note": "two\nlines"},
        {"rationale_refused": " padded"},
        {"scanner_note": "padded "},
        {"rationale_refused": "two  spaces"},
        {"scanner_note": "a\ttab"},
        {"rationale_refused": "hidden\u202e"},
        {"scanner_note": "zero\u200bwidth"},
        {"scanner_note": "bell\x07"},
        {"rationale_refused": None},
        {"scanner_note": None},
        {"rationale_refused": 5},
        {"scanner_note": ["a note"]},
        {"rationale_refused": True},
    ],
)
def test_a_classification_refuses_bad_values_of_the_two_fields(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        StoredClassification.model_validate(_stored(**overrides))


@pytest.mark.parametrize("key", ["scanner_notes", "rationale_refused_by", "reason_by"])
def test_a_classification_refuses_a_key_it_does_not_know(key: str) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        StoredClassification.model_validate(_stored(**{key: "x"}))


# --- The note shown in place of a reason -------------------------------------------------


def test_the_note_shown_is_the_scanner_s_note_about_the_signer(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    finding = stored_finding(item, _one(published, "ECDSA.sol:148:ecrecover"))
    assert note_to_show(finding) == finding.signer_note == item.sink["signer_note"]
    assert note_to_show(finding).startswith(NOTE)


def test_a_finding_with_no_note_gets_what_the_scanner_matched(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    finding = stored_finding(item, _one(published, "ECDSA.sol:148:ecrecover"))
    bare = finding.model_copy(update={"signer_note": ""})
    assert note_to_show(bare) == "The scanner matched ecrecover on this line."
    spaced = finding.model_copy(update={"signer_note": "  two\u200b  words\n"})
    assert note_to_show(spaced) == "two words"
    assert is_plain_text(note_to_show(spaced))


# --- The whole file ----------------------------------------------------------------------


def test_the_whole_source_is_the_file_the_finding_quotes(planned: list[PlannedSink]) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    source = whole_source(item)
    assert source == (REPO_ROOT / str(item.sink["file_path"])).read_text(encoding="utf-8")
    assert source.splitlines()[147] == item.sink["sink_line"]


@pytest.mark.parametrize(
    "path", ["/etc/passwd", "../outside/ECDSA.sol", "corpus/../../ECDSA.sol", "corpus\\ECDSA.sol"]
)
def test_the_whole_source_is_not_read_from_outside_the_repository(
    planned: list[PlannedSink], path: str
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    outside = PlannedSink(item.finding_id, {**item.sink, "file_path": path}, item.model)
    with pytest.raises(LocalPathError, match="does not have a repository-relative path"):
        whole_source(outside)


def test_a_file_that_is_missing_or_does_not_hold_the_line_is_refused(
    planned: list[PlannedSink], tmp_path: Path
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    with pytest.raises(CorpusClassificationError, match="cannot read the file of"):
        whole_source(item, root=tmp_path)
    copy = tmp_path / str(item.sink["file_path"])
    copy.parent.mkdir(parents=True)
    text = (REPO_ROOT / str(item.sink["file_path"])).read_text(encoding="utf-8")
    copy.write_text(text, encoding="utf-8")
    assert whole_source(item, root=tmp_path) == text
    # One line added above moves the line the finding quotes.
    copy.write_text("// a new first line\n" + text, encoding="utf-8")
    with pytest.raises(CorpusClassificationError, match="does not hold its line at line 148"):
        whole_source(item, root=tmp_path)
    copy.write_text("\n".join(text.splitlines()[:100]), encoding="utf-8")
    with pytest.raises(CorpusClassificationError, match="does not hold its line at line 148"):
        whole_source(item, root=tmp_path)
    copy.write_bytes(b"\xff\xfe not text")
    with pytest.raises(CorpusClassificationError, match="cannot read the file of"):
        whole_source(item, root=tmp_path)


# --- The marks ---------------------------------------------------------------------------


def test_a_false_reason_gets_what_the_check_found_and_the_scanner_s_note(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    entry = _one(published, "ECDSA.sol:148:ecrecover")
    assert marks_for(item, entry) == (BELOW + "recover", item.sink["signer_note"])
    assert is_current(item, entry)


def test_a_reason_that_says_nothing_false_gets_no_marks(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    entry = _one(published, "ECDSA.sol:148:ecrecover")
    fixed = entry.model_copy(
        update={"rationale": "The line calls ecrecover in the function tryRecover."}
    )
    assert marks_for(item, fixed) == ("", "")
    # The marks it still carries are then out of date.
    assert not is_current(item, fixed)
    vague = entry.model_copy(update={"rationale": "This code checks who signed a message."})
    assert check_reason(vague.rationale, stored_finding(item, vague)) != []
    assert marks_for(item, vague) == ("", "")


def test_what_the_check_found_is_stored_as_one_plain_line_within_the_limit(
    planned: list[PlannedSink], published: ClassifiedFindings, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _sink(planned, "ECDSA.sol:148:ecrecover")
    entry = _one(published, "ECDSA.sol:148:ecrecover")
    untidy = ["it names\ta  thing", "a second\nline\u200b"]
    monkeypatch.setattr(stored_reasons, "false_statements", lambda *args, **kwargs: untidy)
    assert marks_for(item, entry)[0] == "it names a thing; a second line"
    # The cut falls on the space after the semicolon, which is cut too.
    long = ["it names " + "a" * (MAX_REFUSAL_CHARS - 11), "and more than fits"]
    monkeypatch.setattr(stored_reasons, "false_statements", lambda *args, **kwargs: long)
    found, note = marks_for(item, entry)
    assert found == long[0] + ";"
    assert len(found) == MAX_REFUSAL_CHARS - 1 and is_plain_text(found)
    assert note == item.sink["signer_note"]
    StoredClassification.model_validate(
        {**entry.model_dump(), "rationale_refused": found, "scanner_note": note}
    )


def test_the_check_is_given_the_whole_file(
    planned: list[PlannedSink], published: ClassifiedFindings, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _sink(planned, TRUE_WITH_AN_OVERLOAD_BELOW)
    entry = _one(published, TRUE_WITH_AN_OVERLOAD_BELOW)
    seen: list[str | None] = []

    def record(text: str, finding: object, *, source: str | None = None) -> list[str]:
        seen.append(source)
        return []

    monkeypatch.setattr(stored_reasons, "false_statements", record)
    assert marks_for(item, entry) == ("", "")
    assert seen == [whole_source(item)]


def test_with_marks_changes_only_the_two_fields_and_only_where_the_check_finds_something(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    bare = _unmarked(published)
    assert refused(bare) == []
    marked = with_marks(bare, planned)
    assert marked == published
    assert {_tail(entry.finding_id): entry.rationale_refused for entry in refused(marked)} == (
        FALSE_ON_FINDINGS_PAGE
    )
    keep = {"rationale_refused", "scanner_note"}
    for before, after in zip(bare.classifications, marked.classifications, strict=True):
        assert before.model_dump(exclude=keep) == after.model_dump(exclude=keep)
    assert marked.model_dump(exclude={"classifications"}) == bare.model_dump(
        exclude={"classifications"}
    )
    # A second pass changes nothing.
    assert with_marks(marked, planned) == marked


def test_with_marks_takes_a_mark_away_when_the_check_no_longer_finds_anything(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    tail = "ECDSA.sol:148:ecrecover"
    fixed = ClassifiedFindings.model_validate(
        {
            **published.model_dump(),
            "classifications": [
                {
                    **entry.model_dump(),
                    "rationale": "The line calls ecrecover in the function tryRecover."
                    if _tail(entry.finding_id) == tail
                    else entry.rationale,
                }
                for entry in published.classifications
            ],
        }
    )
    assert [_tail(item.finding_id) for item in out_of_date(fixed, planned)] == [tail]
    again = with_marks(fixed, planned)
    assert (_one(again, tail).rationale_refused, _one(again, tail).scanner_note) == ("", "")
    assert len(refused(again)) == len(FALSE_ON_FINDINGS_PAGE) - 1
    assert out_of_date(again, planned) == []


def test_a_mark_with_another_note_than_the_scanner_s_is_out_of_date(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    tail = "ECDSA.sol:148:ecrecover"
    item = _sink(planned, tail)
    entry = _one(published, tail)
    other_note = entry.model_copy(update={"scanner_note": "Another note."})
    assert other_note.rationale_refused == marks_for(item, other_note)[0]
    assert not is_current(item, other_note)
    other_find = entry.model_copy(update={"rationale_refused": "it says something else"})
    assert other_find.scanner_note == marks_for(item, other_find)[1]
    assert not is_current(item, other_find)
    changed = published.model_copy(
        update={
            "classifications": [
                other_note if one.finding_id == entry.finding_id else one
                for one in published.classifications
            ]
        }
    )
    assert out_of_date(changed, planned) == [item]
    assert with_marks(changed, planned) == published


def test_a_stored_classification_with_no_planned_sink_is_kept_as_it_is(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    tail = "ECDSA.sol:148:ecrecover"
    others = [item for item in planned if _tail(item.finding_id) != tail]
    bare = _unmarked(published)
    marked = with_marks(bare, others)
    assert _one(marked, tail) == _one(bare, tail)
    assert len(refused(marked)) == len(FALSE_ON_FINDINGS_PAGE) - 1
    assert out_of_date(bare, others) == [
        item for item in others if _tail(item.finding_id) in FALSE_ON_FINDINGS_PAGE
    ]
    assert out_of_date(ClassifiedFindings(generated_on="2026-12-23"), planned) == []


# --- The published files -----------------------------------------------------------------


def test_the_published_files_are_marked_as_today_s_checks_mark_them(
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    published: ClassifiedFindings,
    published_samples: ClassifiedFindings,
) -> None:
    assert out_of_date(published, planned) == []
    assert out_of_date(published_samples, samples) == []
    assert with_marks(published, planned) == published
    assert with_marks(published_samples, samples) == published_samples
    assert (len(published.classifications), len(published_samples.classifications)) == (45, 20)


def test_the_published_files_mark_the_seven_false_reasons_and_no_other(
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    published: ClassifiedFindings,
    published_samples: ClassifiedFindings,
) -> None:
    on_findings = {_tail(entry.finding_id): entry for entry in refused(published)}
    on_auditor = {_tail(entry.finding_id): entry for entry in refused(published_samples)}
    assert {tail: entry.rationale_refused for tail, entry in on_findings.items()} == (
        FALSE_ON_FINDINGS_PAGE
    )
    assert {tail: entry.rationale_refused for tail, entry in on_auditor.items()} == (
        FALSE_ON_AUDITOR_PAGE
    )
    assert len(on_findings) + len(on_auditor) == 7
    for stored, sinks in ((published, planned), (published_samples, samples)):
        for entry in refused(stored):
            item = _sink(sinks, _tail(entry.finding_id))
            assert entry.scanner_note == item.sink["signer_note"] != ""
            # What the model said is still in the file.
            assert entry.rationale and entry.rationale != entry.scanner_note
    # The Auditor page's one is the same line as one of the Findings page's.
    tail = "ECDSA.sol:148:ecrecover"
    assert on_auditor[tail].rationale == on_findings[tail].rationale
    assert on_auditor[tail].scanner_note == on_findings[tail].scanner_note


def test_each_marked_reason_names_a_function_the_scanner_s_parser_says_the_line_is_not_in(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    """The check reads the quoted source. This reads the whole file, by another route."""
    assert set(FUNCTION_OF) == set(FALSE_ON_FINDINGS_PAGE)
    for tail, function in FUNCTION_OF.items():
        item = _sink(planned, tail)
        entry = _one(published, tail)
        own = function_of_the_line(whole_source(item), int(item.sink["line_number"]))
        assert own == function, tail
        if entry.rationale_refused.startswith(BELOW):
            named = entry.rationale_refused.removeprefix(BELOW)
            assert named != own, tail
            assert re.search(rf"\b{re.escape(named)}\b", entry.rationale), tail
            assert not re.search(rf"\b{re.escape(own)}\b", entry.rationale), tail
        else:
            # The point multiplication: the reason names the right function and a
            # signature check the line does not make.
            assert entry.rationale_refused == NO_SIGNATURE
            assert "verify signatures" in entry.rationale
            assert "multiplies a secp256k1 point" in entry.scanner_note


def test_a_true_stored_reason_with_an_overload_below_its_line_is_not_marked(
    planned: list[PlannedSink], published: ClassifiedFindings
) -> None:
    """Regression: the check refused it from the quoted source alone, and it is true.

    ``WebAuthn.sol`` line 142 is in ``verify``. The header is above the quoted source,
    and another ``verify`` starts on line 146.
    """
    item = _sink(planned, TRUE_WITH_AN_OVERLOAD_BELOW)
    entry = _one(published, TRUE_WITH_AN_OVERLOAD_BELOW)
    finding = stored_finding(item, entry)
    source = whole_source(item)
    assert "in the verify function" in entry.rationale
    assert function_of_the_line(source, 142) == "verify"
    assert "function verify(" not in finding.context_window.split(finding.sink_line)[0]
    assert "function verify(" in finding.context_window.split(finding.sink_line)[1]
    assert false_statements(entry.rationale, finding) == [BELOW + "verify"]
    assert false_statements(entry.rationale, finding, source=source) == []
    assert marks_for(item, entry) == ("", "")
    assert (entry.rationale_refused, entry.scanner_note) == ("", "")


def test_the_marks_leave_the_stored_guidance_current_and_the_samples_as_a_refresh_makes_them(
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    published: ClassifiedFindings,
    published_samples: ClassifiedFindings,
) -> None:
    assert guidance_out_of_date(published, planned) == []
    assert guidance_out_of_date(published_samples, samples) == []
    taken = corpus_answers(samples, planned, published)
    assert refresh(published_samples, samples, taken, today="2030-01-01") == published_samples
    # The sample that is a corpus finding takes the corpus answer, marks included.
    tail = "ECDSA.sol:148:ecrecover"
    assert taken[tail].rationale_refused == _one(published, tail).rationale_refused
    assert taken[tail].scanner_note == _one(published, tail).scanner_note


def test_the_text_the_pages_show_is_plain_and_holds_no_markup(
    published: ClassifiedFindings, published_samples: ClassifiedFindings
) -> None:
    for entry in refused(published) + refused(published_samples):
        for text in (entry.rationale_refused, entry.scanner_note):
            assert is_plain_text(text)
            assert not set(text) & set("<>&")


# --- The command -------------------------------------------------------------------------


@pytest.fixture
def copies(
    tmp_path: Path, published: ClassifiedFindings, published_samples: ClassifiedFindings
) -> tuple[Path, Path]:
    corpus_path = tmp_path / "classified_findings.json"
    sample_path = tmp_path / "sample_classifications.json"
    write_classified(_unmarked(published), corpus_path)
    write_classified(_unmarked(published_samples), sample_path)
    return corpus_path, sample_path


def _args(copies: tuple[Path, Path], *more: str) -> list[str]:
    return ["--corpus-answers", str(copies[0]), "--sample-answers", str(copies[1]), *more]


def test_command_without_write_prints_what_is_out_of_date_and_writes_nothing(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    before = [path.read_bytes() for path in copies]
    assert main(_args(copies)) == 1
    assert [path.read_bytes() for path in copies] == before
    printed = capsys.readouterr().out
    assert "classified_findings.json: 45 stored reasons" in printed
    assert "sample_classifications.json: 20 stored reasons" in printed
    assert printed.count("a check finds false, so the scanner's note is shown: 6") == 1
    assert printed.count("a check finds false, so the scanner's note is shown: 1") == 1
    assert "  out of date: 6\n" in printed and "  out of date: 1\n" in printed
    assert ":ECDSA.sol:148:ecrecover: " + BELOW + "recover\n" in printed
    assert ":VRF.sol:298:ecrecover: " + NO_SIGNATURE + "\n" in printed
    assert "WebAuthn.sol:142" not in printed
    assert printed.endswith("Nothing was written. Pass --write to write it.\n")
    assert "wrote" not in printed


def test_command_with_write_writes_both_files_as_the_published_ones_are(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(_args(copies, "--write")) == 0
    printed = capsys.readouterr().out
    assert "  wrote classified_findings.json\n" in printed
    assert "  wrote sample_classifications.json\n" in printed
    assert copies[0].read_bytes() == CORPUS_ANSWERS.read_bytes()
    assert copies[1].read_bytes() == SAMPLE_ANSWERS.read_bytes()


def test_a_second_run_of_the_command_finds_nothing_to_write(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(_args(copies, "--write")) == 0
    capsys.readouterr()
    stamps = [path.stat().st_mtime_ns for path in copies]
    for arguments in (_args(copies), _args(copies, "--write")):
        assert main(arguments) == 0
        printed = capsys.readouterr().out
        assert printed.count("  out of date: 0\n") == 2
        assert "wrote" not in printed and "Nothing was written" not in printed
    assert [path.stat().st_mtime_ns for path in copies] == stamps


def test_command_writes_only_the_file_that_is_out_of_date(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    shutil.copyfile(CORPUS_ANSWERS, copies[0])
    stamp = copies[0].stat().st_mtime_ns
    assert main(_args(copies)) == 1
    assert main(_args(copies, "--write")) == 0
    printed = capsys.readouterr().out
    assert "wrote classified_findings.json" not in printed
    assert "  wrote sample_classifications.json\n" in printed
    assert copies[0].stat().st_mtime_ns == stamp
    assert copies[1].read_bytes() == SAMPLE_ANSWERS.read_bytes()


def test_command_exits_one_when_only_the_first_file_is_out_of_date(
    copies: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    shutil.copyfile(SAMPLE_ANSWERS, copies[1])
    assert main(_args(copies)) == 1
    printed = capsys.readouterr().out
    assert "  out of date: 6\n" in printed and "  out of date: 0\n" in printed
    assert printed.endswith("Nothing was written. Pass --write to write it.\n")


def test_command_reports_a_missing_or_invalid_stored_file(
    copies: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "none.json"
    assert main(["--corpus-answers", str(missing), "--sample-answers", str(copies[1])]) == 2
    assert "stored classifications do not exist: none.json" in capsys.readouterr().err
    copies[1].write_text("{not json", encoding="utf-8")
    assert main(_args(copies, "--write")) == 2
    assert "invalid stored classifications" in capsys.readouterr().err
    # A mark without its note is not a stored file.
    one_sided = json.loads(CORPUS_ANSWERS.read_text(encoding="utf-8"))
    one_sided["classifications"][0]["rationale_refused"] = "it says something"
    copies[0].write_text(json.dumps(one_sided), encoding="utf-8")
    assert main(_args(copies)) == 2
    assert "invalid stored classifications" in capsys.readouterr().err


def test_command_refuses_files_that_are_not_the_ones_the_findings_quote(
    copies: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = [path.read_bytes() for path in copies]
    assert main(_args(copies, "--write"), root=tmp_path / "empty") == 2
    assert "cannot read the file of" in capsys.readouterr().err
    assert [path.read_bytes() for path in copies] == before


def test_the_command_makes_no_model_call() -> None:
    """It builds no client and reads no key: the module does not name one."""
    source = Path(stored_reasons.__file__).read_text(encoding="utf-8")
    code = source.split('"""', 2)[2]
    for name in (
        "OpenAICompatibleClient",
        "MeteredClient",
        "Transport",
        "LLM_API_KEY",
        "os.environ",
        ".complete(",
        "write_reason",
        "with_reason",
        "--live",
        "budget",
    ):
        assert name not in code, name
    assert "This command makes no model call and sends nothing anywhere." in source


# --- What is written about it ------------------------------------------------------------


def test_the_write_ups_give_the_counts_the_stored_files_hold(
    planned: list[PlannedSink],
    samples: list[PlannedSink],
    published: ClassifiedFindings,
    published_samples: ClassifiedFindings,
) -> None:
    by_window = 0
    for stored, sinks in ((published, planned), (published_samples, samples)):
        by_id = {entry.finding_id: entry for entry in stored.classifications}
        for item in sinks:
            entry = by_id[item.finding_id]
            by_window += bool(false_statements(entry.rationale, stored_finding(item, entry)))
    counts = (by_window, len(refused(published)), len(refused(published_samples)))
    assert counts == (8, 6, 1)
    for path in (REPO_ROOT / "README.md", REPO_ROOT / "evals" / "guidance" / "README.md"):
        text = " ".join(path.read_text(encoding="utf-8").split())
        assert "of the 8 reasons they refuse" in text, path.name
        assert "7 are false. 1 is true: `WebAuthn.sol` line 142 is in a function `verify`" in text
        assert "6 on the Findings page, and on the Auditor page the same line as one of the 6" in (
            text
        ), path.name
    guide = " ".join(
        (REPO_ROOT / "evals" / "guidance" / "README.md").read_text(encoding="utf-8").split()
    )
    assert "`check_reason` reads the quoted source alone and still refuses that one." in guide
    assert "python -m llm.stored_reasons --write" in guide
    assert "No model takes part." in guide
