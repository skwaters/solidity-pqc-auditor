"""Tests for corpus manifests, scanning, refresh, expansion, and proportions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from corpus.expand import CorpusCandidate, CorpusExpansionError, admit_corpus_candidates
from corpus.index import (
    CorpusEntryResult,
    FindingsIndex,
    get_finding,
    load_findings_index,
    proportion_without_named_sinks,
    refresh_corpus_index,
    scan_corpus,
    search_findings,
    write_findings_index,
)
from corpus.manifest import CorpusEntry, CorpusError, CorpusManifest, load_corpus_manifest
from scanner.sink_scanner import scan_solidity_file

AUTH_SOURCE = """\
pragma solidity ^0.8.0;
contract Auth {
    function f() external pure returns (address) {
        return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0));
    }
}
"""

AUTH_SOURCE_TWO = """\
pragma solidity ^0.8.0;
contract Auth {
    function f() external pure returns (address) {
        return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0));
    }
    function g() external pure returns (address) {
        return ecrecover(bytes32(1), 0, bytes32(0), bytes32(0));
    }
}
"""

REPO_ROOT = Path(__file__).resolve().parents[1]
SEED_MANIFEST = REPO_ROOT / "corpus" / "seed_manifest.json"
GOLDEN = REPO_ROOT / "evals" / "golden_dataset"


def _entry(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "corpus_id": "demo",
        "source_identity": "Demo Source",
        "public_location": "https://example.invalid/demo",
        "revision": "rev-1",
        "usage_signal": "fixture",
        "local_path": "Demo.sol",
    }
    payload.update(overrides)
    return payload


def _write_manifest(tmp_path: Path, entries: list[dict[str, object]]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"entries": entries}), encoding="utf-8")
    return path


def test_seed_manifest_loads() -> None:
    manifest = load_corpus_manifest(SEED_MANIFEST)
    assert [entry.corpus_id for entry in manifest.entries] == [
        "openzeppelin-ecdsa",
        "safe-smart-account",
        "erc20-control",
        "openzeppelin-p256",
    ]
    for entry in manifest.entries:
        assert entry.revision == "golden-v1"
        assert entry.usage_signal


@pytest.mark.parametrize("field_name", ["corpus_id", "revision", "local_path", "usage_signal"])
def test_manifest_rejects_empty_required_strings(field_name: str) -> None:
    with pytest.raises(ValidationError):
        CorpusEntry.model_validate(_entry(**{field_name: ""}))


def test_manifest_rejects_whitespace_only_id() -> None:
    with pytest.raises(ValidationError):
        CorpusEntry.model_validate(_entry(corpus_id="   "))


def test_manifest_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        CorpusEntry.model_validate(_entry(stars=12))


def test_manifest_rejects_negative_usage_value() -> None:
    with pytest.raises(ValidationError):
        CorpusEntry.model_validate(_entry(usage_value=-1))


def test_missing_manifest_raises(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match="does not exist"):
        load_corpus_manifest(tmp_path / "missing.json")


def test_invalid_manifest_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(CorpusError, match="invalid corpus manifest"):
        load_corpus_manifest(path)


def test_empty_corpus_scan_returns_empty_index() -> None:
    index = scan_corpus(CorpusManifest(entries=[]), manifest_dir=Path.cwd())
    assert index.entries == []
    assert index.summary.finding_count == 0
    assert index.summary.percent_without_named_sinks is None


def test_seed_scan_matches_scanner_citations() -> None:
    index = scan_corpus(SEED_MANIFEST)
    by_id = {entry.corpus_id: entry for entry in index.entries}

    ecdsa = by_id["openzeppelin-ecdsa"]
    expected_ecdsa = scan_solidity_file(str(GOLDEN / "ECDSA.sol"))
    assert ecdsa.status == "ok"
    assert [finding.line_number for finding in ecdsa.findings] == [
        int(item["line_number"]) for item in expected_ecdsa
    ]
    assert any(
        finding.line_number == 148 and finding.matched_pattern == "ecrecover"
        for finding in ecdsa.findings
    )
    assert all(finding.unclassified for finding in ecdsa.findings)
    assert all(finding.usage_category.value == "OTHER" for finding in ecdsa.findings)

    safe = by_id["safe-smart-account"]
    expected_safe = scan_solidity_file(str(GOLDEN / "Safe.sol"))
    assert {finding.line_number for finding in safe.findings} == {
        int(item["line_number"]) for item in expected_safe
    }
    assert {325, 329} <= {finding.line_number for finding in safe.findings}

    control = by_id["erc20-control"]
    assert control.findings == []
    assert control.status == "ok"

    p256 = by_id["openzeppelin-p256"]
    assert p256.findings
    assert all(finding.primitive_type.value == "P256" for finding in p256.findings)


def test_rerun_produces_same_finding_identities() -> None:
    first = scan_corpus(SEED_MANIFEST)
    second = scan_corpus(SEED_MANIFEST)
    first_ids = [finding.finding_id for entry in first.entries for finding in entry.findings]
    second_ids = [finding.finding_id for entry in second.entries for finding in entry.findings]
    assert first_ids == second_ids
    assert first_ids


def test_missing_corpus_path_raises(tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path, [_entry(local_path="missing.sol")])
    with pytest.raises(CorpusError, match="does not exist"):
        scan_corpus(manifest)


def test_index_round_trip(tmp_path: Path) -> None:
    index = scan_corpus(SEED_MANIFEST)
    out = tmp_path / "index.json"
    write_findings_index(index, out)
    restored = load_findings_index(out)
    assert restored == index


def test_load_missing_index_raises(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match="does not exist"):
        load_findings_index(tmp_path / "nope.json")


def test_refresh_keeps_unchanged_revision_citations(tmp_path: Path) -> None:
    source = tmp_path / "Auth.sol"
    source.write_text(
        AUTH_SOURCE,
        encoding="utf-8",
    )
    other = tmp_path / "Clean.sol"
    other.write_text("pragma solidity ^0.8.0;\ncontract Clean {}\n", encoding="utf-8")
    manifest_path = _write_manifest(
        tmp_path,
        [
            _entry(corpus_id="auth", local_path="Auth.sol", revision="rev-1"),
            _entry(
                corpus_id="clean", source_identity="Clean", local_path="Clean.sol", revision="rev-1"
            ),
        ],
    )
    manifest = load_corpus_manifest(manifest_path)
    first = scan_corpus(manifest, manifest_dir=tmp_path)
    refreshed = refresh_corpus_index(manifest, first, manifest_dir=tmp_path)
    assert refreshed.entries[0].findings == first.entries[0].findings
    assert refreshed.entries[1].findings == first.entries[1].findings


def test_refresh_replaces_only_changed_revision(tmp_path: Path) -> None:
    auth = tmp_path / "Auth.sol"
    auth.write_text(
        AUTH_SOURCE,
        encoding="utf-8",
    )
    clean = tmp_path / "Clean.sol"
    clean.write_text("pragma solidity ^0.8.0;\ncontract Clean {}\n", encoding="utf-8")
    manifest = load_corpus_manifest(
        _write_manifest(
            tmp_path,
            [
                _entry(corpus_id="auth", local_path="Auth.sol", revision="rev-1"),
                _entry(
                    corpus_id="clean",
                    source_identity="Clean",
                    local_path="Clean.sol",
                    revision="rev-1",
                ),
            ],
        )
    )
    first = scan_corpus(manifest, manifest_dir=tmp_path)
    auth.write_text(
        AUTH_SOURCE_TWO,
        encoding="utf-8",
    )
    changed = CorpusManifest(
        entries=[
            manifest.entries[0].model_copy(update={"revision": "rev-2"}),
            manifest.entries[1],
        ]
    )
    refreshed = refresh_corpus_index(changed, first, manifest_dir=tmp_path)
    by_id = {entry.corpus_id: entry for entry in refreshed.entries}
    assert len(by_id["auth"].findings) == 2
    assert by_id["auth"].revision == "rev-2"
    assert by_id["clean"].findings == first.entries[1].findings
    assert by_id["clean"].revision == "rev-1"


def test_failed_rescan_preserves_previous_findings(tmp_path: Path) -> None:
    auth = tmp_path / "Auth.sol"
    auth.write_text(
        AUTH_SOURCE,
        encoding="utf-8",
    )
    manifest = load_corpus_manifest(
        _write_manifest(
            tmp_path, [_entry(corpus_id="auth", local_path="Auth.sol", revision="rev-1")]
        )
    )
    first = scan_corpus(manifest, manifest_dir=tmp_path)
    assert first.entries[0].findings
    auth.unlink()
    changed = CorpusManifest(entries=[manifest.entries[0].model_copy(update={"revision": "rev-2"})])
    refreshed = refresh_corpus_index(changed, first, manifest_dir=tmp_path)
    assert refreshed.entries[0].status == "failed"
    assert refreshed.entries[0].findings == first.entries[0].findings
    assert refreshed.entries[0].error


def _candidate(**overrides: object) -> CorpusCandidate:
    payload: dict[str, object] = {
        "corpus_id": "new-lib",
        "source_identity": "New Lib",
        "public_location": "https://example.invalid/new",
        "revision": "v1",
        "usage_signal": "package dependents",
        "local_path": "New.sol",
        "usage_value": 10,
        "usage_source": "fixture-dependents",
    }
    payload.update(overrides)
    return CorpusCandidate.model_validate(payload)


def test_expansion_admits_threshold_and_rejects_others() -> None:
    manifest = CorpusManifest(
        entries=[
            CorpusEntry.model_validate(_entry(source_identity="Demo Source", revision="rev-1"))
        ]
    )
    updated, decisions = admit_corpus_candidates(
        manifest,
        [
            _candidate(corpus_id="at-threshold", source_identity="At", usage_value=10),
            _candidate(corpus_id="below", source_identity="Below", usage_value=9),
            _candidate(
                corpus_id="missing", source_identity="Missing", usage_value=None, usage_source=None
            ),
            _candidate(
                corpus_id="dup",
                source_identity="Demo Source",
                revision="rev-1",
                usage_value=50,
            ),
        ],
        threshold=10,
        usage_signal="package dependents",
    )
    by_id = {item.corpus_id: item for item in decisions}
    assert by_id["at-threshold"].admitted is True
    assert by_id["below"].admitted is False
    assert by_id["missing"].reason == "missing usage measurement"
    assert by_id["dup"].reason == "duplicate source identity and revision"
    assert [entry.corpus_id for entry in updated.entries] == ["demo", "at-threshold"]
    admitted = updated.entries[1]
    assert admitted.usage_value == 10
    assert admitted.revision == "v1"
    assert updated.usage_threshold == 10


def test_expansion_rejects_negative_threshold() -> None:
    with pytest.raises(CorpusExpansionError, match="threshold"):
        admit_corpus_candidates(CorpusManifest(), [], threshold=-1, usage_signal="dependents")


def test_expansion_rejects_empty_usage_signal() -> None:
    with pytest.raises(CorpusExpansionError, match="usage_signal"):
        admit_corpus_candidates(CorpusManifest(), [], threshold=1, usage_signal="  ")


def test_proportion_uses_successful_scans_only() -> None:
    index = scan_corpus(SEED_MANIFEST)
    summary = proportion_without_named_sinks(index)
    successful = [entry for entry in index.entries if entry.status == "ok"]
    without = [entry for entry in successful if not entry.findings]
    assert summary.successful_scans == len(successful)
    assert summary.repositories_without_named_sinks == len(without)
    assert summary.percent_without_named_sinks == (len(without) / len(successful)) * 100
    assert summary.repositories_without_named_sinks == 1


def test_proportion_excludes_failed_entries() -> None:
    index = FindingsIndex(
        entries=[
            CorpusEntryResult(
                corpus_id="ok-empty",
                source_identity="Empty",
                revision="r1",
                status="ok",
                findings=[],
                scanned_revision="r1",
            ),
            CorpusEntryResult(
                corpus_id="failed",
                source_identity="Failed",
                revision="r1",
                status="failed",
                findings=[],
                error="missing",
            ),
        ]
    )
    summary = proportion_without_named_sinks(index)
    assert summary.successful_scans == 1
    assert summary.failed_scans == 1
    assert summary.percent_without_named_sinks == 100.0


def test_search_and_get_finding() -> None:
    index = scan_corpus(SEED_MANIFEST)
    ecrecover = search_findings(index, primitive="ECRECOVER")
    assert ecrecover
    assert all(item.primitive_type.value == "ECRECOVER" for item in ecrecover)
    found = get_finding(index, ecrecover[0].finding_id)
    assert found.line_number == ecrecover[0].line_number
    assert search_findings(index, primitive="RSA") == []
    with pytest.raises(CorpusError, match="unknown finding id"):
        get_finding(index, "missing-id")
    with pytest.raises(CorpusError, match="non-empty"):
        get_finding(index, "  ")


def test_findings_index_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        FindingsIndex.model_validate({"entries": [], "summary": {}, "extra": True})
