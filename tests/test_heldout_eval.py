"""Held-out benchmark: manifest contracts, pinned sources, labels, and per-sink scoring."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from evals.heldout import (
    DEFAULT_DATASET,
    LABEL_KINDS,
    README_BLOCK_END,
    README_BLOCK_START,
    HeldoutError,
    HeldoutManifest,
    HeldoutMetrics,
    HeldoutSource,
    LabelledSink,
    SourceRole,
    SourceScore,
    finding_keys,
    format_rate,
    load_heldout_manifest,
    load_verified_source,
    metrics_json,
    render_readme_block,
    replace_readme_block,
    run_heldout_eval,
    score_source,
)
from evals.run_heldout_eval import format_summary, main, update_readme
from pydantic import ValidationError

from schemas.audit_schema import PrimitiveType

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"

# SPDX identifiers as the upstream headers spell them; Wormhole writes "Apache 2".
PERMISSIVE_LICENCES = frozenset(
    {"MIT", "BSD-3-Clause", "Apache-2.0", "Apache 2", "MIT OR Apache-2.0"}
)

COMMIT = "a" * 40
SHA256 = "b" * 64


def _source_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "source_id": "example",
        "repository": "github.com/example/repo",
        "ref": "v1.0.0",
        "commit": COMMIT,
        "upstream_path": "src/Example.sol",
        "local_path": "sources/repo/commit/Example.sol",
        "license": "MIT",
        "sha256": SHA256,
        "role": "library",
        "sinks": [{"line": 3, "kind": "ECRECOVER", "text": "ecrecover("}],
    }
    payload.update(overrides)
    return payload


def _write_dataset(tmp_path: Path, source: str, sinks: list[dict[str, Any]], role: str) -> Path:
    """Create a one-file dataset under ``tmp_path`` and return its manifest path."""
    local = Path("sources") / "repo" / COMMIT / "Example.sol"
    target = tmp_path / local
    target.parent.mkdir(parents=True)
    target.write_text(source, encoding="utf-8")
    payload = _source_payload(
        local_path=local.as_posix(),
        sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
        role=role,
        sinks=sinks,
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"sources": [payload]}), encoding="utf-8")
    return manifest


ECRECOVER_SOURCE = (
    "contract A {\n"
    "    function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {\n"
    "        return ecrecover(h, v, r, s);\n"
    "    }\n"
    "}\n"
)


# --- Label and manifest contracts -------------------------------------------------


def test_label_accepts_every_primitive_type() -> None:
    for kind in sorted(LABEL_KINDS):
        assert LabelledSink(line=1, kind=kind, text="x").key == (1, kind)
    assert {member.value for member in PrimitiveType} == LABEL_KINDS
    assert {"ERC1271", "ERC2612_PERMIT"} <= LABEL_KINDS


@pytest.mark.parametrize("line", [0, -1])
def test_label_rejects_non_positive_lines(line: int) -> None:
    with pytest.raises(ValidationError):
        LabelledSink(line=line, kind="ECRECOVER", text="ecrecover(")


@pytest.mark.parametrize("kind", ["", "ecrecover", "KECCAK", "ERC20"])
def test_label_rejects_unknown_kinds(kind: str) -> None:
    with pytest.raises(ValidationError):
        LabelledSink(line=1, kind=kind, text="ecrecover(")


@pytest.mark.parametrize("text", ["", "   ", "\t"])
def test_label_rejects_blank_text(text: str) -> None:
    with pytest.raises(ValidationError):
        LabelledSink(line=1, kind="ECRECOVER", text=text)


def test_label_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        LabelledSink.model_validate({"line": 1, "kind": "ECRECOVER", "text": "x", "note": "y"})


@pytest.mark.parametrize("field_name", ["line", "kind", "text"])
def test_label_requires_every_field(field_name: str) -> None:
    payload = {"line": 1, "kind": "ECRECOVER", "text": "x"}
    del payload[field_name]
    with pytest.raises(ValidationError):
        LabelledSink.model_validate(payload)


def test_source_accepts_a_valid_payload() -> None:
    source = HeldoutSource.model_validate(_source_payload())
    assert source.role is SourceRole.LIBRARY
    assert [sink.key for sink in source.sinks] == [(3, "ECRECOVER")]


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_id": ""},
        {"source_id": "  "},
        {"repository": ""},
        {"ref": " "},
        {"upstream_path": ""},
        {"license": ""},
        {"commit": "abc123"},
        {"commit": "A" * 40},
        {"commit": None},
        {"sha256": "b" * 63},
        {"sha256": "B" * 64},
        {"sha256": None},
        {"local_path": ""},
        {"local_path": "/etc/passwd.sol"},
        {"local_path": "../outside/Example.sol"},
        {"local_path": "sources/repo/Example.txt"},
        {"role": "fixture"},
        {"role": None},
        {"sinks": [{"line": 0, "kind": "ECRECOVER", "text": "x"}]},
        {"sinks": "none"},
    ],
)
def test_source_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        HeldoutSource.model_validate(_source_payload(**overrides))


def test_source_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        HeldoutSource.model_validate(_source_payload(stars=1000))


def test_source_rejects_duplicate_labels() -> None:
    label = {"line": 3, "kind": "ECRECOVER", "text": "ecrecover("}
    with pytest.raises(ValidationError, match="duplicate label"):
        HeldoutSource.model_validate(_source_payload(sinks=[label, dict(label)]))


def test_source_allows_two_kinds_on_one_line() -> None:
    source = HeldoutSource.model_validate(
        _source_payload(
            sinks=[
                {"line": 3, "kind": "ECRECOVER", "text": "a"},
                {"line": 3, "kind": "ERC1271", "text": "b"},
            ]
        )
    )
    assert len(source.sinks) == 2


def test_control_source_must_not_have_labels() -> None:
    with pytest.raises(ValidationError, match="control source"):
        HeldoutSource.model_validate(_source_payload(role="control"))


def test_control_source_defaults_to_no_labels_when_sinks_are_omitted() -> None:
    payload = _source_payload(role="control")
    del payload["sinks"]
    assert HeldoutSource.model_validate(payload).sinks == []


def test_non_control_source_needs_a_label() -> None:
    with pytest.raises(ValidationError, match="at least one labelled sink"):
        HeldoutSource.model_validate(_source_payload(sinks=[]))


def test_manifest_rejects_empty_source_list() -> None:
    with pytest.raises(ValidationError):
        HeldoutManifest.model_validate({"sources": []})


def test_manifest_rejects_missing_sources() -> None:
    with pytest.raises(ValidationError):
        HeldoutManifest.model_validate({})


def test_manifest_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        HeldoutManifest.model_validate({"sources": [_source_payload()], "version": 2})


@pytest.mark.parametrize("field_name", ["source_id", "local_path"])
def test_manifest_rejects_duplicate_sources(field_name: str) -> None:
    first = _source_payload()
    second = _source_payload(source_id="other", local_path="sources/repo/commit/Other.sol")
    second[field_name] = first[field_name]
    with pytest.raises(ValidationError, match=f"duplicate {field_name}"):
        HeldoutManifest.model_validate({"sources": [first, second]})


def test_manifest_round_trips_through_json() -> None:
    manifest = load_heldout_manifest()
    assert HeldoutManifest.model_validate_json(manifest.model_dump_json()) == manifest


def test_missing_manifest_raises(tmp_path: Path) -> None:
    with pytest.raises(HeldoutError, match="not found"):
        load_heldout_manifest(tmp_path / "nope.json")


@pytest.mark.parametrize("content", ["{not json", "[]", '{"sources": []}', '{"sources": 1}'])
def test_invalid_manifest_raises(tmp_path: Path, content: str) -> None:
    path = tmp_path / "manifest.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(HeldoutError, match="invalid held-out manifest"):
        load_heldout_manifest(path)


# --- The committed dataset ---------------------------------------------------------


def test_committed_sources_match_their_pins_and_labels() -> None:
    manifest = load_heldout_manifest()
    for source in manifest.sources:
        text = load_verified_source(source)
        assert f"SPDX-License-Identifier: {source.license}" in text
        assert source.commit in source.local_path


def test_committed_dataset_has_controls_libraries_and_consumers() -> None:
    manifest = load_heldout_manifest()
    roles = {source.role for source in manifest.sources}
    assert roles == set(SourceRole)
    assert sum(len(source.sinks) for source in manifest.sources) >= 40
    controls = [source for source in manifest.sources if source.role is SourceRole.CONTROL]
    assert len(controls) >= 4


def test_committed_dataset_is_spread_over_many_repositories() -> None:
    manifest = load_heldout_manifest()
    assert len(manifest.sources) >= 28
    assert len({source.repository for source in manifest.sources}) >= 12
    labels = sum(len(source.sinks) for source in manifest.sources)
    largest = max(len(source.sinks) for source in manifest.sources)
    assert largest * 3 <= labels, "one file holds more than a third of the labels"


# Kinds no file of the set has. Only an ERC-4337 EntryPoint is known to make
# these calls, and its reference implementation is under GPL-3.0.
KINDS_WITHOUT_A_LABEL = frozenset({"ERC4337_VALIDATION", "ERC4337_AGGREGATOR"})


def test_committed_dataset_labels_every_sink_kind_but_two_and_none_twice_on_a_line() -> None:
    manifest = load_heldout_manifest()
    kinds = {sink.kind for source in manifest.sources for sink in source.sinks}
    assert KINDS_WITHOUT_A_LABEL < LABEL_KINDS
    assert kinds == LABEL_KINDS - KINDS_WITHOUT_A_LABEL
    for source in manifest.sources:
        keys = [sink.key for sink in source.sinks]
        assert len(keys) == len(set(keys)), source.source_id


def test_heldout_notes_name_the_kinds_without_a_label() -> None:
    notes = (DEFAULT_DATASET / "README.md").read_text(encoding="utf-8")
    limits = notes[notes.index("## Limits") : notes.index("## Adding a source")]
    (line,) = [line for line in limits.splitlines() if "have no label here" in line]
    assert set(re.findall(r"`([A-Z0-9_]+)`", line)) == KINDS_WITHOUT_A_LABEL
    assert "GPL-3.0" in line and "unit tests" in line


def test_committed_sources_have_permissive_licences() -> None:
    manifest = load_heldout_manifest()
    for source in manifest.sources:
        assert source.license in PERMISSIVE_LICENCES, source.source_id


def test_heldout_notes_state_the_measured_misses_and_set_size() -> None:
    """The notes list misses by hand; fail when the counts no longer match a fresh run."""
    notes = (DEFAULT_DATASET / "README.md").read_text(encoding="utf-8")
    manifest = load_heldout_manifest()
    metrics = run_heldout_eval()
    assert (
        f"does not report {metrics.false_negatives} of the {metrics.labelled} labelled sinks"
        in notes
    )
    repositories = len({source.repository for source in manifest.sources})
    assert f"{len(manifest.sources)} files from {repositories} repositories" in notes
    largest = max(manifest.sources, key=lambda source: len(source.sinks))
    assert f"holds {len(largest.sinks)} of the {metrics.labelled} labels" in notes
    known_misses = notes[notes.index("## Known misses") : notes.index("## Limits")]
    table_rows = [line for line in known_misses.splitlines() if line.startswith("| ")][2:]
    assert sum(int(row.split("|")[3]) for row in table_rows) == metrics.false_negatives
    for score in metrics.by_kind():
        assert (f"`{score.kind}`" in known_misses) == (score.labelled > score.detected), score.kind
    assert f"from {repositories} repositories" in README.read_text(encoding="utf-8")


def test_every_vendored_file_is_listed_in_the_manifest() -> None:
    manifest = load_heldout_manifest()
    listed = {source.local_path for source in manifest.sources}
    listed |= {item.local_path for source in manifest.sources for item in source.imports}
    on_disk = {
        path.relative_to(DEFAULT_DATASET).as_posix()
        for path in (DEFAULT_DATASET / "sources").rglob("*.sol")
    }
    assert on_disk == listed


def test_heldout_sources_are_not_golden_corpus_or_sample_files() -> None:
    """The set stays held out: no file is one the scanner rules were written against."""
    manifest = load_heldout_manifest()
    heldout = {source.sha256 for source in manifest.sources}
    other_roots = [
        REPO_ROOT / "evals" / "golden_dataset",
        REPO_ROOT / "corpus" / "sources",
        REPO_ROOT / "website" / "samples",
    ]
    others = {
        hashlib.sha256(path.read_bytes()).hexdigest()
        for root in other_roots
        for path in root.rglob("*.sol")
    }
    assert others
    assert heldout.isdisjoint(others)


def test_hash_mismatch_raises(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 3, "kind": "ECRECOVER", "text": "ecrecover("}],
        "library",
    )
    source = load_heldout_manifest(manifest_path).sources[0]
    (tmp_path / source.local_path).write_text(ECRECOVER_SOURCE + "// edited\n", encoding="utf-8")
    with pytest.raises(HeldoutError, match="sha256 mismatch"):
        load_verified_source(source, tmp_path)


def test_missing_source_file_raises(tmp_path: Path) -> None:
    source = HeldoutSource.model_validate(_source_payload())
    with pytest.raises(HeldoutError, match="not found"):
        load_verified_source(source, tmp_path)


def test_label_past_end_of_file_raises(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 99, "kind": "ECRECOVER", "text": "ecrecover("}],
        "library",
    )
    source = load_heldout_manifest(manifest_path).sources[0]
    with pytest.raises(HeldoutError, match="past the end"):
        load_verified_source(source, tmp_path)


def test_label_text_on_wrong_line_raises(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 2, "kind": "ECRECOVER", "text": "ecrecover("}],
        "library",
    )
    source = load_heldout_manifest(manifest_path).sources[0]
    with pytest.raises(HeldoutError, match="is not on line 2"):
        load_verified_source(source, tmp_path)


# --- Scoring -----------------------------------------------------------------------


def _score(labelled: list[tuple[int, str]], found: list[tuple[int, str]]) -> SourceScore:
    return score_source(source_id="s", role="library", labelled=labelled, found=found)


def test_score_counts_matches_misses_and_unexpected_findings() -> None:
    score = _score(
        labelled=[(10, "ECRECOVER"), (20, "ECDSA"), (30, "P256")],
        found=[(10, "ECRECOVER"), (30, "P256"), (40, "RSA")],
    )
    assert score.matched == ((10, "ECRECOVER"), (30, "P256"))
    assert score.missed == ((20, "ECDSA"),)
    assert score.unexpected == ((40, "RSA"),)
    assert (score.true_positives, score.false_negatives, score.false_positives) == (2, 1, 1)


def test_score_treats_a_kind_mismatch_as_a_miss_and_a_false_positive() -> None:
    score = _score(labelled=[(10, "ECRECOVER")], found=[(10, "BLS12_PRECOMPILE")])
    assert score.true_positives == 0
    assert score.missed == ((10, "ECRECOVER"),)
    assert score.unexpected == ((10, "BLS12_PRECOMPILE"),)


def test_score_treats_a_line_mismatch_as_a_miss_and_a_false_positive() -> None:
    score = _score(labelled=[(10, "ECDSA")], found=[(11, "ECDSA")])
    assert (score.true_positives, score.false_negatives, score.false_positives) == (0, 1, 1)


def test_score_counts_repeated_keys_once() -> None:
    score = _score(
        labelled=[(10, "ECRECOVER"), (10, "ECRECOVER")],
        found=[(10, "ECRECOVER"), (10, "ECRECOVER"), (10, "ECRECOVER")],
    )
    assert (score.true_positives, score.false_negatives, score.false_positives) == (1, 0, 0)


def test_score_with_no_labels_and_no_findings_is_empty() -> None:
    score = _score(labelled=[], found=[])
    assert (score.true_positives, score.false_negatives, score.false_positives) == (0, 0, 0)


def test_score_on_a_control_counts_every_finding_as_unexpected() -> None:
    score = score_source(
        source_id="c", role="control", labelled=[], found=[(5, "MODEXP_PRECOMPILE")]
    )
    assert score.false_positives == 1
    assert score.true_positives == 0


def test_finding_keys_collapse_patterns_of_one_kind_on_one_line() -> None:
    sinks: list[dict[str, str | int]] = [
        {"line_number": 7, "matched_pattern": "0x06"},
        {"line_number": 7, "matched_pattern": "0x08"},
        {"line_number": 7, "matched_pattern": "ecrecover"},
        {"line_number": 9, "matched_pattern": "0x01"},
    ]
    assert finding_keys(sinks) == {
        (7, "BN254_PRECOMPILE"),
        (7, "ECRECOVER"),
        (9, "ECRECOVER"),
    }


def test_finding_keys_reject_unknown_patterns() -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        finding_keys([{"line_number": 1, "matched_pattern": "keccak256"}])


def test_metrics_aggregate_counts_and_rates() -> None:
    metrics = HeldoutMetrics(
        sources=(
            _score(
                labelled=[(1, "ECRECOVER"), (2, "ECDSA"), (3, "ECDSA")],
                found=[(1, "ECRECOVER"), (2, "ECDSA")],
            ),
            score_source(source_id="c", role="control", labelled=[], found=[(9, "RSA")]),
        )
    )
    assert (metrics.true_positives, metrics.false_negatives, metrics.false_positives) == (2, 1, 1)
    assert metrics.labelled == 3
    assert metrics.reported == 3
    assert metrics.recall == pytest.approx(2 / 3)
    assert metrics.precision == pytest.approx(2 / 3)
    assert [(k.kind, k.labelled, k.detected) for k in metrics.by_kind()] == [
        ("ECDSA", 2, 1),
        ("ECRECOVER", 1, 1),
    ]


def test_metrics_rates_are_undefined_without_labels_or_findings() -> None:
    metrics = HeldoutMetrics(sources=(_score(labelled=[], found=[]),))
    assert metrics.recall is None
    assert metrics.precision is None
    assert format_rate(metrics.recall) == "n/a"
    assert metrics.by_kind() == ()


def test_metrics_with_no_findings_have_zero_recall_and_undefined_precision() -> None:
    metrics = HeldoutMetrics(sources=(_score(labelled=[(1, "ECDSA")], found=[]),))
    assert metrics.recall == 0.0
    assert metrics.precision is None


@pytest.mark.parametrize(
    ("rate", "expected"),
    [(0.0, "0%"), (1.0, "100%"), (14 / 43, "33%"), (0.826, "83%"), (None, "n/a")],
)
def test_format_rate(rate: float | None, expected: str) -> None:
    assert format_rate(rate) == expected


# --- Running the benchmark ---------------------------------------------------------


def test_run_scores_a_detected_sink(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 3, "kind": "ECRECOVER", "text": "ecrecover("}],
        "library",
    )
    metrics = run_heldout_eval(manifest_path)
    assert (metrics.true_positives, metrics.false_negatives, metrics.false_positives) == (1, 0, 0)
    assert metrics.recall == 1.0
    assert metrics.precision == 1.0


def test_run_scores_a_missed_label_and_an_unexpected_finding(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 2, "kind": "ERC2612_PERMIT", "text": "function f("}],
        "consumer",
    )
    metrics = run_heldout_eval(manifest_path)
    assert metrics.sources[0].missed == ((2, "ERC2612_PERMIT"),)
    assert metrics.sources[0].unexpected == ((3, "ECRECOVER"),)
    assert metrics.recall == 0.0
    assert metrics.precision == 0.0


def test_run_counts_findings_in_a_control_as_false_positives(tmp_path: Path) -> None:
    manifest_path = _write_dataset(tmp_path, ECRECOVER_SOURCE, [], "control")
    metrics = run_heldout_eval(manifest_path)
    assert metrics.false_positives == 1
    assert metrics.recall is None
    assert metrics.precision == 0.0


def test_run_refuses_a_tampered_source(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 3, "kind": "ECRECOVER", "text": "ecrecover("}],
        "library",
    )
    source = load_heldout_manifest(manifest_path).sources[0]
    (tmp_path / source.local_path).write_text("contract A {}\n", encoding="utf-8")
    with pytest.raises(HeldoutError, match="sha256 mismatch"):
        run_heldout_eval(manifest_path)


def test_committed_benchmark_is_deterministic_and_consistent() -> None:
    manifest = load_heldout_manifest()
    first = run_heldout_eval()
    second = run_heldout_eval()
    assert first == second
    assert first.labelled == sum(len(source.sinks) for source in manifest.sources)
    assert [score.source_id for score in first.sources] == [
        source.source_id for source in manifest.sources
    ]
    assert first.recall is not None
    assert 0.0 <= first.recall <= 1.0


def test_metrics_json_reports_counts_and_misses(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 2, "kind": "ERC1271", "text": "function f("}],
        "consumer",
    )
    payload = json.loads(metrics_json(run_heldout_eval(manifest_path)))
    assert payload["true_positives"] == 0
    assert payload["false_negatives"] == 1
    assert payload["false_positives"] == 1
    assert payload["recall"] == 0.0
    assert payload["by_kind"] == [{"kind": "ERC1271", "labelled": 1, "detected": 0}]
    assert payload["sources"][0]["missed"] == [[2, "ERC1271"]]
    assert payload["sources"][0]["unexpected"] == [[3, "ECRECOVER"]]


def test_summary_states_numerators_and_denominators(tmp_path: Path) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [
            {"line": 3, "kind": "ECRECOVER", "text": "ecrecover("},
            {"line": 2, "kind": "ERC1271", "text": "function f("},
        ],
        "consumer",
    )
    summary = format_summary(run_heldout_eval(manifest_path))
    assert "recall: 50% (1 of 2 labelled sinks reported)" in summary
    assert "precision: 100% (1 of 1 findings match a label)" in summary
    assert "kind ERC1271: 0 of 1" in summary
    assert "missed: 2:ERC1271" in summary
    assert "example [consumer]: tp=1 fp=0 fn=1" in summary


def test_cli_prints_summary_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest_path = _write_dataset(
        tmp_path,
        ECRECOVER_SOURCE,
        [{"line": 3, "kind": "ECRECOVER", "text": "ecrecover("}],
        "library",
    )
    assert main(["--manifest", str(manifest_path), "--json"]) == 0
    output = capsys.readouterr().out
    assert "Held-out benchmark (per sink)" in output
    assert json.loads(output[output.index("{") :])["true_positives"] == 1


# --- README block ------------------------------------------------------------------


def test_readme_block_matches_the_measured_benchmark() -> None:
    """Scanner or label changes must update the published numbers in the same change."""
    readme = README.read_text(encoding="utf-8")
    block = render_readme_block(run_heldout_eval())
    assert block in readme, "run: python evals/run_heldout_eval.py --update-readme"


def test_readme_block_states_counts_behind_each_rate() -> None:
    metrics = HeldoutMetrics(
        sources=(
            _score(labelled=[(1, "ECRECOVER"), (2, "ECDSA")], found=[(1, "ECRECOVER"), (5, "RSA")]),
            score_source(source_id="c", role="control", labelled=[], found=[]),
        )
    )
    block = render_readme_block(metrics)
    assert block.startswith(README_BLOCK_START)
    assert block.endswith(README_BLOCK_END)
    assert "| Sink recall | 50% | 1 of 2 labelled sinks reported |" in block
    assert "| Sink precision | 50% | 1 of 2 findings match a label |" in block
    assert "| Sources | 2 | 1 are controls with no sinks |" in block
    assert "| `ECDSA` | 1 | 0 |" in block
    assert "| `ECRECOVER` | 1 | 1 |" in block


def test_replace_readme_block_swaps_only_the_marked_section() -> None:
    text = f"before\n{README_BLOCK_START}\nold\n{README_BLOCK_END}\nafter\n"
    new_block = f"{README_BLOCK_START}\nnew\n{README_BLOCK_END}"
    assert replace_readme_block(text, new_block) == f"before\n{new_block}\nafter\n"


@pytest.mark.parametrize(
    "text",
    [
        "no markers at all",
        f"{README_BLOCK_START} only a start",
        f"{README_BLOCK_END} only an end",
        f"{README_BLOCK_START}{README_BLOCK_END}{README_BLOCK_START}{README_BLOCK_END}",
        f"{README_BLOCK_END} reversed {README_BLOCK_START}",
    ],
)
def test_replace_readme_block_rejects_bad_markers(text: str) -> None:
    with pytest.raises(HeldoutError):
        replace_readme_block(text, "block")


def test_update_readme_writes_the_block(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(f"intro\n{README_BLOCK_START}\n{README_BLOCK_END}\n", encoding="utf-8")
    metrics = HeldoutMetrics(sources=(_score(labelled=[(1, "ECDSA")], found=[(1, "ECDSA")]),))
    update_readme(metrics, readme)
    text = readme.read_text(encoding="utf-8")
    assert "| Sink recall | 100% | 1 of 1 labelled sinks reported |" in text
    assert text.startswith("intro\n")


def test_readme_describes_golden_recall_as_per_file() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "scored per file" in readme
    assert "evals/heldout_dataset/README.md" in readme
    assert "python evals/run_heldout_eval.py" in readme


def test_heldout_module_does_not_import_llm_sdks() -> None:
    source = (REPO_ROOT / "evals" / "heldout.py").read_text(encoding="utf-8")
    for sdk in ("openai", "anthropic", "httpx", "requests"):
        assert f"import {sdk}" not in source
        assert f"from {sdk}" not in source
