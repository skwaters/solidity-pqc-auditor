"""Mark the stored reasons a check finds false, and store the scanner's note to show instead.

Two files hold what a model said about fixed findings:

    website/data/classified_findings.json       the tracked corpus (the Findings page)
    website/data/sample_classifications.json    the Auditor page's samples

The reason in them is the classification call's. That call is not told which line the
scanner matched, and some of its reasons say something false about the line: they place
it in a function that starts below it, or say a signature is verified where the scanner
found a point multiplication (``llm.reason.false_statements``).

This command makes no model call and sends nothing anywhere. For each stored
classification it runs those checks over the stored reason. Where one finds something,
it stores what was found (``rationale_refused``) and the scanner's own note on the line
(``scanner_note``), and the site shows the note in place of the model's sentence. The
model's sentence stays in the file as the record of what the model said. Where the
checks find nothing, both fields are empty.

The checks read the whole file as well as the source a finding quotes. The quoted
source is a window: where the header of the line's own function is above it and an
overload of the same name starts below the line, the window alone makes a true reason
look false. One stored reason is like that (``WebAuthn.sol`` line 142) and is not
marked.

A reason that is only vague is left alone: one that does not name what the scanner
matched, or the kind of cryptography, says too little and nothing false.

A stored classification is out of date when its two fields are not what the checks give
today: the reason, the quoted source, the scanner's answer or a check has changed.

Print what is out of date:

    python -m llm.stored_reasons

Write it:

    python -m llm.stored_reasons --write
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from corpus.index import load_findings_index
from corpus.manifest import CorpusError
from llm.classifier import ClassificationError, load_router_config_from_env
from llm.corpus_classifier import (
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    MAX_REFUSAL_CHARS,
    ROOT,
    ClassifiedFindings,
    CorpusClassificationError,
    PlannedSink,
    StoredClassification,
    check_sink_paths,
    clean_model_text,
    load_classified,
    plan_sinks,
    short_reason,
    write_classified,
)
from llm.corpus_classifier import DEFAULT_OUTPUT as CORPUS_ANSWERS
from llm.reason import false_statements
from llm.sample_classifier import DEFAULT_OUTPUT as SAMPLE_ANSWERS
from llm.sample_classifier import plan_sample_sinks
from llm.stored_guidance import stored_finding
from pipeline.sample_scans import SAMPLES_DIR, SampleScansError
from schemas.audit_schema import CryptographicFinding


def note_to_show(finding: CryptographicFinding) -> str:
    """Return the scanner's own words about a line, to show in place of a refused reason.

    That is the scanner's note about the signer, which says what the line does. A
    finding from a scanner that wrote no note gets what the scanner matched.
    """
    note = clean_model_text(finding.signer_note)
    return note or clean_model_text(f"The scanner matched {finding.matched_pattern} on this line.")


def whole_source(item: PlannedSink, *, root: Path = ROOT) -> str:
    """Return the text of the file a planned sink is from, read from the repository.

    Raises:
        LocalPathError: The sink does not have a repository-relative path.
        CorpusClassificationError: The file cannot be read, or does not hold the
            sink's line at its line number, so it is not the file the finding quotes.
    """
    check_sink_paths([item])
    try:
        source = (root / str(item.sink["file_path"])).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise CorpusClassificationError(f"cannot read the file of {item.finding_id}") from exc
    lines = source.splitlines()
    number = int(item.sink["line_number"])
    if not 1 <= number <= len(lines) or lines[number - 1] != item.sink["sink_line"]:
        raise CorpusClassificationError(
            f"the file of {item.finding_id} does not hold its line at line {number}"
        )
    return source


def marks_for(
    item: PlannedSink, entry: StoredClassification, *, root: Path = ROOT
) -> tuple[str, str]:
    """Return what today's checks give a stored classification: what is false, and the note.

    Both are empty when the checks find nothing false in the stored reason.

    Raises:
        LocalPathError: The sink does not have a repository-relative path.
        CorpusClassificationError: The sink's file is not the one the finding quotes.
    """
    finding = stored_finding(item, entry)
    found = false_statements(entry.rationale, finding, source=whole_source(item, root=root))
    if not found:
        return "", ""
    refused = clean_model_text("; ".join(found))[:MAX_REFUSAL_CHARS].rstrip()
    return refused, note_to_show(finding)


def is_current(item: PlannedSink, entry: StoredClassification, *, root: Path = ROOT) -> bool:
    """Return whether a stored classification's two fields are what the checks give today."""
    return (entry.rationale_refused, entry.scanner_note) == marks_for(item, entry, root=root)


def out_of_date(
    stored: ClassifiedFindings, planned: Sequence[PlannedSink], *, root: Path = ROOT
) -> list[PlannedSink]:
    """Return the planned sinks whose stored classification is not current.

    A sink with no stored classification has no reason to check, and is left out.
    """
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    return [
        item
        for item in planned
        if item.finding_id in by_id and not is_current(item, by_id[item.finding_id], root=root)
    ]


def refused(stored: ClassifiedFindings) -> list[StoredClassification]:
    """Return the stored classifications whose reason is marked as refused."""
    return [entry for entry in stored.classifications if entry.rationale_refused]


def with_marks(
    stored: ClassifiedFindings, planned: Sequence[PlannedSink], *, root: Path = ROOT
) -> ClassifiedFindings:
    """Return the stored file with every planned sink's two fields as the checks give today.

    Nothing else is changed: not the reason, the labels, the guidance, the dates or the
    cost. A stored classification with no planned sink is kept as it is.
    """
    by_id = {item.finding_id: item for item in planned}
    entries: list[StoredClassification] = []
    for entry in stored.classifications:
        item = by_id.get(entry.finding_id)
        if item is None:
            entries.append(entry)
            continue
        found, note = marks_for(item, entry, root=root)
        entries.append(
            StoredClassification.model_validate(
                {**entry.model_dump(), "rationale_refused": found, "scanner_note": note}
            )
        )
    return stored.model_copy(update={"classifications": entries})


def _one_file(
    path: Path,
    stored: ClassifiedFindings,
    planned: Sequence[PlannedSink],
    *,
    write: bool,
    root: Path,
) -> int:
    """Print one file's state, write it when asked, and return how many were out of date."""
    stale = out_of_date(stored, planned, root=root)
    updated = with_marks(stored, planned, root=root)
    marked = refused(updated)
    print(f"{path.name}: {len(stored.classifications)} stored reasons")
    print(f"  a check finds false, so the scanner's note is shown: {len(marked)}")
    for entry in marked:
        print(f"    {entry.finding_id}: {entry.rationale_refused}")
    print(f"  out of date: {len(stale)}")
    if write and stale:
        write_classified(updated, path)
        print(f"  wrote {path.name}")
    return len(stale)


def main(argv: list[str] | None = None, *, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Mark the stored reasons a check finds false, and store the scanner's note to "
            "show instead. No model call is made."
        )
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Corpus manifest")
    parser.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="Stored findings index")
    parser.add_argument(
        "--corpus-answers",
        type=Path,
        default=CORPUS_ANSWERS,
        help="Stored classifications of the tracked corpus",
    )
    parser.add_argument("--samples", type=Path, default=SAMPLES_DIR, help="Folder of the samples")
    parser.add_argument(
        "--sample-answers",
        type=Path,
        default=SAMPLE_ANSWERS,
        help="Stored classifications of the samples",
    )
    parser.add_argument("--write", action="store_true", help="Write the files that are out of date")
    args = parser.parse_args(argv)
    corpus_path: Path = args.corpus_answers.resolve()
    sample_path: Path = args.sample_answers.resolve()
    try:
        router = load_router_config_from_env()
        corpus = plan_sinks(
            args.manifest.resolve(), load_findings_index(args.index.resolve()), router=router
        )
        samples = plan_sample_sinks(args.samples.resolve(), router=router)
        stale = _one_file(
            corpus_path, load_classified(corpus_path), corpus, write=args.write, root=root
        )
        stale += _one_file(
            sample_path, load_classified(sample_path), samples, write=args.write, root=root
        )
    except (
        CorpusClassificationError,
        CorpusError,
        ClassificationError,
        SampleScansError,
        ValueError,
    ) as exc:
        print(short_reason(exc), file=sys.stderr)
        return 2
    if stale and not args.write:
        print("Nothing was written. Pass --write to write it.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
