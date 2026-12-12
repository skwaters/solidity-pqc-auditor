"""The untouched split: files labelled before the scanner was first run on them.

These tests keep the split apart from the held-out set, keep its notes in step with
a fresh run, and check the runner and README block that report it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path

import pytest
from evals import run_heldout_eval as runner
from evals.heldout import (
    DEFAULT_MANIFEST,
    HELDOUT_SPLIT,
    LABEL_KINDS,
    README_BLOCK_END,
    README_BLOCK_START,
    SPLITS,
    UNTOUCHED_BLOCK_END,
    UNTOUCHED_BLOCK_START,
    UNTOUCHED_DATASET,
    UNTOUCHED_MANIFEST,
    UNTOUCHED_SPLIT,
    BenchmarkSplit,
    HeldoutError,
    HeldoutMetrics,
    SourceRole,
    load_heldout_manifest,
    load_verified_source,
    render_readme_block,
    replace_readme_block,
    run_heldout_eval,
    score_source,
)
from evals.run_heldout_eval import format_summary, main, update_readme

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
NOTES = UNTOUCHED_DATASET / "README.md"
LABELS_COMMIT = "a3889c4"
UPDATE = "run: python evals/run_heldout_eval.py --split untouched --update-readme"

PERMISSIVE_LICENCES = frozenset(
    {"MIT", "BSD-3-Clause", "Apache-2.0", "MIT OR Apache-2.0", "MIT AND Apache-2.0"}
)
# Files whose own headers say they are adapted from a file in another set.
ADAPTED_SOURCES = ("nouns-erc721-checkpointable", "circle-signature-checker")
# What the first run measured. These never change: later scanner changes are
# recorded beside them, not in place of them.
FIRST_RUN_REPORTED_LABELS = 21
FIRST_RUN_LABELLED = 23
FIRST_RUN_FINDINGS = 22
# Sources where the first run reported fewer labelled sinks than were labelled.
FIRST_RUN_SHORTFALLS = {"circle-signature-checker": 0}
FIRST_RUN_SECTION = "## Result of the first run"
CHANGES_SECTION = "## Changes since the first run"


def _repository_key(location: str) -> str:
    """Reduce ``https://github.com/Owner/Name`` or ``github.com/Owner/Name`` to one form."""
    return location.removeprefix("https://").removeprefix("http://").rstrip("/").lower()


def _metrics(labelled: list[tuple[int, str]], found: list[tuple[int, str]]) -> HeldoutMetrics:
    return HeldoutMetrics(
        sources=(
            score_source(source_id="example", role="consumer", labelled=labelled, found=found),
        )
    )


# --- The two splits ----------------------------------------------------------------


def test_there_are_exactly_two_splits_and_held_out_is_the_default() -> None:
    assert SPLITS == {"heldout": HELDOUT_SPLIT, "untouched": UNTOUCHED_SPLIT}
    assert HELDOUT_SPLIT.manifest == DEFAULT_MANIFEST
    assert (HELDOUT_SPLIT.block_start, HELDOUT_SPLIT.block_end) == (
        README_BLOCK_START,
        README_BLOCK_END,
    )
    assert UNTOUCHED_SPLIT.manifest == UNTOUCHED_MANIFEST
    assert (UNTOUCHED_SPLIT.block_start, UNTOUCHED_SPLIT.block_end) == (
        UNTOUCHED_BLOCK_START,
        UNTOUCHED_BLOCK_END,
    )


@pytest.mark.parametrize("field", [f.name for f in dataclasses.fields(BenchmarkSplit)])
def test_the_splits_share_no_name_title_manifest_or_marker(field: str) -> None:
    assert getattr(HELDOUT_SPLIT, field) != getattr(UNTOUCHED_SPLIT, field)


def test_split_markers_do_not_contain_each_other() -> None:
    markers = [
        README_BLOCK_START,
        README_BLOCK_END,
        UNTOUCHED_BLOCK_START,
        UNTOUCHED_BLOCK_END,
    ]
    for marker in markers:
        assert sum(marker in other for other in markers) == 1, marker


def test_a_split_cannot_be_changed_after_it_is_defined() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        UNTOUCHED_SPLIT.manifest = DEFAULT_MANIFEST  # type: ignore[misc]


def test_the_untouched_manifest_sits_in_its_own_directory() -> None:
    assert UNTOUCHED_MANIFEST.parent == UNTOUCHED_DATASET
    assert UNTOUCHED_DATASET.name == "untouched_dataset"
    assert UNTOUCHED_DATASET != DEFAULT_MANIFEST.parent
    assert UNTOUCHED_MANIFEST.is_file()


# --- The committed files and labels ------------------------------------------------


def test_committed_sources_match_their_pins_and_labels() -> None:
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    for source in manifest.sources:
        text = load_verified_source(source, UNTOUCHED_DATASET)
        assert f"SPDX-License-Identifier: {source.license}" in text, source.source_id
        assert source.commit in source.local_path, source.source_id
        assert source.local_path.endswith("/" + Path(source.upstream_path).name)
        assert not source.imports, source.source_id


def test_committed_sources_have_permissive_licences() -> None:
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    for source in manifest.sources:
        assert source.license in PERMISSIVE_LICENCES, source.source_id


def test_committed_split_has_every_role_and_one_file_per_repository() -> None:
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    assert {source.role for source in manifest.sources} == set(SourceRole)
    assert len(manifest.sources) >= 10
    controls = [source for source in manifest.sources if source.role is SourceRole.CONTROL]
    assert len(controls) >= 2
    repositories = [_repository_key(source.repository) for source in manifest.sources]
    assert len(set(repositories)) == len(repositories)


def test_every_vendored_file_is_listed_in_the_manifest() -> None:
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    listed = {source.local_path for source in manifest.sources}
    on_disk = {
        path.relative_to(UNTOUCHED_DATASET).as_posix()
        for path in (UNTOUCHED_DATASET / "sources").rglob("*")
        if path.is_file()
    }
    assert on_disk == listed


def test_no_label_is_repeated_on_a_line() -> None:
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    for source in manifest.sources:
        keys = [sink.key for sink in source.sinks]
        assert len(keys) == len(set(keys)), source.source_id


def test_untouched_repositories_are_in_no_other_set() -> None:
    """A project already in the held-out set or the corpus is not untouched."""
    untouched = {
        _repository_key(source.repository)
        for source in load_heldout_manifest(UNTOUCHED_MANIFEST).sources
    }
    heldout = {_repository_key(source.repository) for source in load_heldout_manifest().sources}
    tracked = json.loads(
        (REPO_ROOT / "corpus" / "tracked_manifest.json").read_text(encoding="utf-8")
    )
    corpus = {_repository_key(entry["public_location"]) for entry in tracked["entries"]}
    assert heldout
    assert any(location.startswith("github.com/") for location in corpus)
    assert untouched.isdisjoint(heldout)
    assert untouched.isdisjoint(corpus)


def test_untouched_files_are_copies_of_no_other_solidity_file() -> None:
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    untouched = {source.sha256 for source in manifest.sources}
    other_roots = [
        REPO_ROOT / "evals" / "heldout_dataset",
        REPO_ROOT / "evals" / "golden_dataset",
        REPO_ROOT / "corpus" / "sources",
        REPO_ROOT / "website" / "samples",
    ]
    others = {
        hashlib.sha256(path.read_bytes()).hexdigest()
        for root in other_roots
        for path in root.rglob("*.sol")
    }
    assert len(others) > 50
    assert untouched.isdisjoint(others)


def test_source_ids_are_shared_with_no_held_out_source() -> None:
    untouched = {source.source_id for source in load_heldout_manifest(UNTOUCHED_MANIFEST).sources}
    heldout = {source.source_id for source in load_heldout_manifest().sources}
    assert untouched.isdisjoint(heldout)


def test_the_held_out_manifest_lists_no_untouched_file() -> None:
    """The 48-file figures stay as they are: nothing here is added to that manifest."""
    untouched = {source.sha256 for source in load_heldout_manifest(UNTOUCHED_MANIFEST).sources}
    heldout = load_heldout_manifest()
    assert untouched.isdisjoint(source.sha256 for source in heldout.sources)
    assert all("untouched" not in source.local_path for source in heldout.sources)


def test_scanner_sources_do_not_name_the_untouched_split() -> None:
    """No rule may be written for a file in this split."""
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    names = {"untouched"} | {source.source_id for source in manifest.sources}
    for path in sorted((REPO_ROOT / "src" / "scanner").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for name in names:
            assert name not in text, f"{path.name} names {name}"


# --- The measured result and the notes ---------------------------------------------


def test_the_run_is_deterministic_and_consistent() -> None:
    first = run_heldout_eval(UNTOUCHED_MANIFEST)
    second = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert first == second
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    assert [score.source_id for score in first.sources] == [
        source.source_id for source in manifest.sources
    ]
    assert first.labelled == sum(len(source.sinks) for source in manifest.sources)
    assert first.true_positives + first.false_negatives == first.labelled
    assert first.true_positives + first.false_positives == first.reported


def test_run_resolves_sources_beside_the_untouched_manifest() -> None:
    assert run_heldout_eval(UNTOUCHED_MANIFEST) == run_heldout_eval(
        UNTOUCHED_MANIFEST, UNTOUCHED_DATASET
    )
    with pytest.raises(HeldoutError, match="held-out source not found"):
        run_heldout_eval(UNTOUCHED_MANIFEST, DEFAULT_MANIFEST.parent)


def _section(notes: str, start: str, end: str) -> str:
    assert notes.count(f"\n{start}\n") == 1, start
    return notes[notes.index(start) : notes.index(end)]


def test_notes_keep_the_first_run_result() -> None:
    """The first run is history: its figures stay whatever the scanner reports now."""
    first = _section(NOTES.read_text(encoding="utf-8"), FIRST_RUN_SECTION, CHANGES_SECTION)
    assert (
        f"The scanner reported {FIRST_RUN_REPORTED_LABELS} of the {FIRST_RUN_LABELLED} "
        f"labelled sinks, and {FIRST_RUN_REPORTED_LABELS} of its {FIRST_RUN_FINDINGS} "
        "findings match a label. Neither control has a finding."
    ) in first
    rows = [line for line in first.splitlines() if line.startswith("| ")][2:]
    assert len(rows) == FIRST_RUN_LABELLED - FIRST_RUN_REPORTED_LABELS
    assert [row.split("|")[2].strip() for row in rows] == ["`ECDSA`", "`ERC1271`"]
    assert "line 44" in rows[0] and "lines 64 to 70" in rows[1] and "line 66" in rows[1]
    assert "the one false positive" in first
    assert "The scoring was not relaxed for it." in first
    assert FIRST_RUN_LABELLED == sum(
        len(source.sinks) for source in load_heldout_manifest(UNTOUCHED_MANIFEST).sources
    )


def test_notes_state_the_result_now() -> None:
    """The notes are written by hand; fail when they no longer match a fresh run."""
    notes = NOTES.read_text(encoding="utf-8")
    changes = _section(notes, CHANGES_SECTION, "## Limits")
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert (
        f"The scanner now reports {metrics.true_positives} of the {metrics.labelled} labelled "
        f"sinks, and {metrics.true_positives} of its {metrics.reported} findings match a label."
    ) in changes
    assert f"{len(metrics.sources)} files and {metrics.labelled} labels" in notes
    control_findings = sum(
        score.false_positives for score in metrics.sources if score.role == "control"
    )
    assert ("Neither control has a finding." in changes) == (control_findings == 0)


def test_notes_say_the_figures_now_are_not_a_first_run() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    changes = _section(notes, CHANGES_SECTION, "## Limits")
    assert "These figures are not a first-run measurement" in changes
    assert "This split is not an independent test of the changed rule." in changes
    assert "No file, pin or label was changed." in changes
    assert "One scanner rule has been changed since the first run" in notes[: notes.index("## ")]
    rows = [line for line in changes.splitlines() if line.startswith("| 20")]
    assert len(rows) == 1
    date, change, effect = (cell.strip() for cell in rows[0].strip("|").split("|"))
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", date)
    assert change.startswith("Issue #121.")
    assert "line 64" in effect
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert (metrics.true_positives, metrics.reported) != (
        FIRST_RUN_REPORTED_LABELS,
        FIRST_RUN_FINDINGS,
    ), "the figures equal the first run again: say so in the notes"


def test_notes_table_lists_every_source_with_its_counts() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    contents = _section(notes, "## Contents", FIRST_RUN_SECTION)
    rows = [line for line in contents.splitlines() if line.startswith("| `")]
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    scores = {score.source_id: score for score in run_heldout_eval(UNTOUCHED_MANIFEST).sources}
    assert len(rows) == len(manifest.sources)
    for row, source in zip(rows, manifest.sources, strict=True):
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        score = scores[source.source_id]
        owner_and_name = source.repository.removeprefix("github.com/")
        assert cells[0] == f"`{source.source_id}`"
        assert cells[1] == f"{owner_and_name} `{Path(source.upstream_path).name}`"
        assert cells[2] == source.role.value
        assert len(cells) == 6
        assert int(cells[3]) == len(source.sinks), source.source_id
        first_run = FIRST_RUN_SHORTFALLS.get(source.source_id, len(source.sinks))
        assert int(cells[4]) == first_run, source.source_id
        assert int(cells[5]) == score.true_positives, source.source_id
    assert "| Labelled | First run | Now |" in contents
    first_run_total = sum(int(row.strip("|").split("|")[4]) for row in rows)
    assert first_run_total == FIRST_RUN_REPORTED_LABELS


def test_notes_give_a_cause_for_every_sink_still_missed() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    changes = _section(notes, CHANGES_SECTION, "## Limits")
    assert changes.count("still not reported:") == 1
    result = changes[changes.index("still not reported:") :]
    rows = [line for line in result.splitlines() if line.startswith("| ")][2:]
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert len(rows) == metrics.false_negatives
    missed = {
        score.kind: score.labelled - score.detected
        for score in metrics.by_kind()
        if score.labelled > score.detected
    }
    named = [row.split("|")[2].strip().strip("`") for row in rows]
    assert {kind: named.count(kind) for kind in set(named)} == missed
    for score in metrics.sources:
        for line, _kind in score.missed:
            assert f"line {line}" in result or f"lines {line} to" in result, score.source_id
        for line, _kind in score.unexpected:
            assert f"line {line}" in result, score.source_id
    assert ("the one false positive" in result) == (metrics.false_positives == 1)


def test_notes_state_the_limits_with_measured_counts() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    limits = notes[notes.index("## Limits") : notes.index("## Changing this split")]
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    largest = max(manifest.sources, key=lambda source: len(source.sinks))
    assert f"holds {len(largest.sinks)} of the {metrics.labelled} labels" in limits
    assert "`FCL_elliptic`" in limits and largest.source_id == "fcl-elliptic"
    labelled_kinds = {sink.kind for source in manifest.sources for sink in source.sinks}
    (unlabelled_line,) = [line for line in limits.splitlines() if "have no label here" in line]
    assert set(re.findall(r"`([A-Z0-9_]+)`", unlabelled_line)) == LABEL_KINDS - labelled_kinds
    assert "have not been reviewed independently" in limits
    assert f"after commit `{LABELS_COMMIT}`" in limits


def test_notes_state_the_result_without_the_two_adapted_files() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert {score.source_id for score in metrics.sources} >= set(ADAPTED_SOURCES)
    rest = HeldoutMetrics(
        sources=tuple(s for s in metrics.sources if s.source_id not in ADAPTED_SOURCES)
    )
    false_positives = "no false positive" if rest.false_positives == 0 else "false positives"
    assert (
        f"Without these two files the result is {rest.true_positives} of {rest.labelled} "
        f"labelled sinks reported, with {false_positives}."
    ) in notes
    by_id = {
        source.source_id: source for source in load_heldout_manifest(UNTOUCHED_MANIFEST).sources
    }
    assert f"`ERC721Checkpointable` ({len(by_id[ADAPTED_SOURCES[0]].sinks)} label)" in notes
    assert f"`SignatureChecker` ({len(by_id[ADAPTED_SOURCES[1]].sinks)} labels)" in notes


def test_notes_describe_how_the_files_were_chosen() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    chosen = notes[notes.index("## How the files were chosen") : notes.index("## Contents")]
    assert f"committed in `{LABELS_COMMIT}`" in chosen
    assert "The scanner was first run on them after that commit." in chosen
    assert "No file was dropped and no label was changed after the scan, then or since." in chosen
    assert "For the first run the scanner was at commit `788cf6f`." in chosen
    assert "No scanner rule was changed" not in notes
    assert "replaced before any scan" in chosen
    assert "evals/heldout_dataset/README.md" in chosen
    assert "python evals/run_heldout_eval.py --split untouched" in notes
    assert "python evals/website_benchmarks.py" in notes


# --- README block ------------------------------------------------------------------


def test_readme_block_matches_the_measured_split() -> None:
    readme = README.read_text(encoding="utf-8")
    block = render_readme_block(run_heldout_eval(UNTOUCHED_MANIFEST), UNTOUCHED_SPLIT)
    assert block in readme, UPDATE


def test_readme_keeps_both_blocks_apart_and_in_order() -> None:
    readme = README.read_text(encoding="utf-8")
    positions = [
        readme.index(marker)
        for marker in (
            README_BLOCK_START,
            README_BLOCK_END,
            UNTOUCHED_BLOCK_START,
            UNTOUCHED_BLOCK_END,
        )
    ]
    assert positions == sorted(positions)
    for marker in (UNTOUCHED_BLOCK_START, UNTOUCHED_BLOCK_END):
        assert readme.count(marker) == 1
    heldout_block = readme[positions[0] : positions[1]]
    assert "Untouched" not in heldout_block
    assert render_readme_block(run_heldout_eval()) in readme


def test_readme_describes_the_untouched_split() -> None:
    readme = README.read_text(encoding="utf-8")
    start = readme.index("### Untouched split")
    section = readme[start : readme.index("The website homepage shows", start)]
    manifest = load_heldout_manifest(UNTOUCHED_MANIFEST)
    repositories = len({source.repository for source in manifest.sources})
    assert f"{len(manifest.sources)} files from {repositories} repositories" in section
    assert f"(`{LABELS_COMMIT}`)" in section
    assert "before the scanner was first run on it" in section
    assert "are not added to it" in section
    assert "evals/untouched_dataset/README.md" in section
    assert "python evals/run_heldout_eval.py --split untouched" in section
    assert (
        f"The first run reported {FIRST_RUN_REPORTED_LABELS} of the {FIRST_RUN_LABELLED} "
        f"labelled sinks (91%), and {FIRST_RUN_REPORTED_LABELS} of its {FIRST_RUN_FINDINGS} "
        "findings matched a label (95%)."
    ) in section
    assert "the figures below are not a first-run measurement" in section
    assert section.index("not a first-run measurement") < section.index(UNTOUCHED_SPLIT.block_start)
    assert "no scanner rule was changed" not in section
    assert "Both sinks missed in the first run" in section
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert ("It is still missed." in section) == (metrics.false_negatives == 1)
    assert metrics.false_positives == 0
    assert "golden, held-out and untouched figures" in readme


def test_homepage_says_whether_its_figures_are_a_first_run() -> None:
    """The page shows the figures now. It must say so while they differ from the first run."""
    page = (REPO_ROOT / "website" / "index.html").read_text(encoding="utf-8")
    start = page.index("<h3>Untouched split, scored per sink</h3>")
    section = page[start : page.index('id="untouched-recall-rate"', start)]
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    now = (metrics.true_positives, metrics.labelled, metrics.reported)
    first = (FIRST_RUN_REPORTED_LABELS, FIRST_RUN_LABELLED, FIRST_RUN_FINDINGS)
    assert ("the figures below are not a first-run measurement" in section) == (now != first)
    scored_lower = now[0] > first[0] and now[0] * first[2] > first[0] * now[2]
    assert ("The first run scored lower" in section) == scored_lower
    assert "no scanner rule was changed" not in page


def test_held_out_notes_point_to_the_untouched_split() -> None:
    notes = (DEFAULT_MANIFEST.parent / "README.md").read_text(encoding="utf-8")
    assert "`evals/untouched_dataset/`" in notes
    assert "its figures are reported separately" in notes


def test_render_readme_block_uses_the_markers_and_heading_of_its_split() -> None:
    metrics = _metrics(labelled=[(1, "ECDSA"), (2, "RSA")], found=[(1, "ECDSA")])
    untouched = render_readme_block(metrics, UNTOUCHED_SPLIT)
    heldout = render_readme_block(metrics)
    assert untouched.startswith(UNTOUCHED_BLOCK_START + "\n| Untouched-split metric | Result |")
    assert untouched.endswith(UNTOUCHED_BLOCK_END)
    assert heldout.startswith(README_BLOCK_START + "\n| Held-out metric | Result |")
    assert heldout.endswith(README_BLOCK_END)
    assert heldout == render_readme_block(metrics, HELDOUT_SPLIT)
    assert untouched.splitlines()[2:-1] == heldout.splitlines()[2:-1]
    assert "| Sink recall | 50% | 1 of 2 labelled sinks reported |" in untouched


def test_replace_readme_block_changes_only_the_block_of_its_split() -> None:
    heldout = f"{README_BLOCK_START}\nheld\n{README_BLOCK_END}"
    text = f"a\n{heldout}\nb\n{UNTOUCHED_BLOCK_START}\nold\n{UNTOUCHED_BLOCK_END}\nc\n"
    new_block = f"{UNTOUCHED_BLOCK_START}\nnew\n{UNTOUCHED_BLOCK_END}"
    assert replace_readme_block(text, new_block, UNTOUCHED_SPLIT) == (
        f"a\n{heldout}\nb\n{new_block}\nc\n"
    )
    assert replace_readme_block(text, "X") == (
        f"a\nX\nb\n{UNTOUCHED_BLOCK_START}\nold\n{UNTOUCHED_BLOCK_END}\nc\n"
    )


@pytest.mark.parametrize(
    "text",
    [
        "no markers at all",
        f"{README_BLOCK_START}{README_BLOCK_END} only the held-out block",
        f"{UNTOUCHED_BLOCK_START} only a start",
        f"{UNTOUCHED_BLOCK_END} only an end",
        f"{UNTOUCHED_BLOCK_START}{UNTOUCHED_BLOCK_END}{UNTOUCHED_BLOCK_START}{UNTOUCHED_BLOCK_END}",
        f"{UNTOUCHED_BLOCK_END} reversed {UNTOUCHED_BLOCK_START}",
    ],
)
def test_replace_readme_block_rejects_bad_untouched_markers(text: str) -> None:
    with pytest.raises(HeldoutError, match="untouched benchmark"):
        replace_readme_block(text, "block", UNTOUCHED_SPLIT)


def test_update_readme_writes_only_the_block_of_its_split(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    held = f"{README_BLOCK_START}\nheld-out figures\n{README_BLOCK_END}"
    readme.write_text(
        f"intro\n{held}\nmiddle\n{UNTOUCHED_BLOCK_START}\n{UNTOUCHED_BLOCK_END}\nend\n",
        encoding="utf-8",
    )
    update_readme(_metrics([(1, "ECDSA")], [(1, "ECDSA")]), readme, UNTOUCHED_SPLIT)
    text = readme.read_text(encoding="utf-8")
    assert f"intro\n{held}\nmiddle\n{UNTOUCHED_BLOCK_START}\n| Untouched-split metric" in text
    assert "| Sink recall | 100% | 1 of 1 labelled sinks reported |" in text
    assert text.endswith(f"{UNTOUCHED_BLOCK_END}\nend\n")


def test_update_readme_refuses_a_readme_without_the_untouched_block(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    original = f"{README_BLOCK_START}\nheld-out figures\n{README_BLOCK_END}\n"
    readme.write_text(original, encoding="utf-8")
    with pytest.raises(HeldoutError):
        update_readme(_metrics([(1, "ECDSA")], [(1, "ECDSA")]), readme, UNTOUCHED_SPLIT)
    assert readme.read_text(encoding="utf-8") == original


# --- The runner --------------------------------------------------------------------


def test_summary_is_headed_by_the_title_of_its_split() -> None:
    metrics = _metrics(labelled=[(1, "ECDSA")], found=[(1, "ECDSA")])
    assert format_summary(metrics).splitlines()[0] == "Held-out benchmark (per sink)"
    untouched = format_summary(metrics, UNTOUCHED_SPLIT)
    assert untouched.splitlines()[0] == "Untouched split (per sink)"
    assert untouched.splitlines()[1:] == format_summary(metrics).splitlines()[1:]


def test_cli_runs_the_untouched_split(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--split", "untouched", "--json"]) == 0
    output = capsys.readouterr().out
    metrics = run_heldout_eval(UNTOUCHED_MANIFEST)
    assert output.startswith("Untouched split (per sink)\n")
    assert f"({metrics.true_positives} of {metrics.labelled} labelled sinks reported)" in output
    assert f"({metrics.true_positives} of {metrics.reported} findings match a label)" in output
    assert json.loads(output[output.index("{") :]) == metrics.as_dict()
    assert "solady-ecdsa" not in output


def test_cli_runs_the_held_out_set_by_default(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    default_output = capsys.readouterr().out
    assert main(["--split", "heldout"]) == 0
    assert capsys.readouterr().out == default_output
    assert default_output.startswith("Held-out benchmark (per sink)\n")
    assert "solady-ecdsa" in default_output
    assert "fcl-elliptic" not in default_output


@pytest.mark.parametrize("value", ["", "golden", "Untouched", "untouched ", "all"])
def test_cli_rejects_an_unknown_split(value: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["--split", value])
    assert raised.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_cli_manifest_option_overrides_the_manifest_of_the_split(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--split", "untouched", "--manifest", str(DEFAULT_MANIFEST)]) == 0
    output = capsys.readouterr().out
    assert output.startswith("Untouched split (per sink)\n")
    assert "solady-ecdsa" in output


@pytest.mark.parametrize("split", [HELDOUT_SPLIT, UNTOUCHED_SPLIT], ids=lambda split: split.name)
def test_cli_update_readme_writes_only_the_block_of_the_chosen_split(
    split: BenchmarkSplit,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(
        f"{README_BLOCK_START}\nheld\n{README_BLOCK_END}\n"
        f"{UNTOUCHED_BLOCK_START}\nuntouched\n{UNTOUCHED_BLOCK_END}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(runner, "DEFAULT_README", readme)
    assert main(["--split", split.name, "--update-readme"]) == 0
    assert f"Updated {readme}" in capsys.readouterr().out
    text = readme.read_text(encoding="utf-8")
    other = UNTOUCHED_SPLIT if split is HELDOUT_SPLIT else HELDOUT_SPLIT
    assert render_readme_block(run_heldout_eval(split.manifest), split) in text
    kept = "untouched" if split is HELDOUT_SPLIT else "held"
    assert f"{other.block_start}\n{kept}\n{other.block_end}\n" in text
