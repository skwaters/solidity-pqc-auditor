"""Tracked corpus expansion uses recorded usage measurements."""

from __future__ import annotations

import json
from pathlib import Path

from corpus.expand import CorpusCandidate, admit_corpus_candidates
from corpus.index import proportion_without_named_sinks, scan_corpus
from corpus.manifest import load_corpus_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]
SEED = REPO_ROOT / "corpus" / "seed_manifest.json"
TRACKED = REPO_ROOT / "corpus" / "tracked_manifest.json"
RULE = REPO_ROOT / "corpus" / "usage_rule.json"
MEASUREMENTS = REPO_ROOT / "corpus" / "usage_measurements.json"
CANDIDATES = REPO_ROOT / "corpus" / "expansion_candidates.json"
INDEX_PATH = REPO_ROOT / "website" / "data" / "findings_index.json"


def test_recorded_measurements_match_published_sources() -> None:
    measurements = json.loads(MEASUREMENTS.read_text(encoding="utf-8"))
    by_package = {item["package"]: item for item in measurements["packages"]}
    assert by_package["@openzeppelin/contracts"]["downloads"] == 1548557
    assert by_package["@safe-global/safe-contracts"]["downloads"] == 16787
    assert measurements["window_start"] == "2026-12-03"
    assert measurements["window_end"] == "2026-12-09"
    for item in measurements["packages"]:
        assert item["source"].startswith("https://api.npmjs.org/downloads/point/last-week/")


def test_expansion_admits_measured_candidates_and_rejects_missing() -> None:
    rule = json.loads(RULE.read_text(encoding="utf-8"))
    seed = load_corpus_manifest(SEED)
    raw_candidates = json.loads(CANDIDATES.read_text(encoding="utf-8"))
    candidates = [CorpusCandidate.model_validate(item) for item in raw_candidates]
    updated, decisions = admit_corpus_candidates(
        seed,
        candidates,
        threshold=int(rule["usage_threshold"]),
        usage_signal=str(rule["usage_signal"]),
    )
    by_id = {item.corpus_id: item for item in decisions}
    assert by_id["openzeppelin-signature-checker"].admitted is True
    assert by_id["openzeppelin-rsa"].admitted is True
    assert by_id["groth16-pairing-verifier"].admitted is True
    assert by_id["unmeasured-candidate"].admitted is False
    assert by_id["unmeasured-candidate"].reason == "missing usage measurement"

    tracked = load_corpus_manifest(TRACKED)
    assert [entry.corpus_id for entry in tracked.entries] == [
        entry.corpus_id for entry in updated.entries
    ]
    assert tracked.usage_threshold == rule["usage_threshold"]
    admitted = [entry for entry in tracked.entries if entry.usage_value is not None]
    assert admitted
    assert all(entry.usage_value is not None and entry.usage_value >= 10000 for entry in admitted)
    by_id = {entry.corpus_id: entry for entry in admitted}
    assert by_id["openzeppelin-signature-checker"].revision == (
        "69c8def5f222ff96f2b5beff05dfba996368aa79"
    )
    assert by_id["openzeppelin-rsa"].revision == "69c8def5f222ff96f2b5beff05dfba996368aa79"
    assert by_id["groth16-pairing-verifier"].revision == "eval-fixture-v1"


def test_published_index_matches_tracked_corpus_scan() -> None:
    scanned = scan_corpus(TRACKED)
    published = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    assert published["summary"]["finding_count"] == scanned.summary.finding_count
    assert published["summary"]["tracked_repositories"] == scanned.summary.tracked_repositories
    recomputed = proportion_without_named_sinks(scanned)
    assert (
        published["summary"]["percent_without_named_sinks"]
        == recomputed.percent_without_named_sinks
    )
    assert {entry.corpus_id for entry in scanned.entries} >= {
        "openzeppelin-ecdsa",
        "openzeppelin-signature-checker",
        "openzeppelin-rsa",
        "groth16-pairing-verifier",
    }
    signature = next(
        entry for entry in scanned.entries if entry.corpus_id == "openzeppelin-signature-checker"
    )
    assert signature.findings
    control = next(entry for entry in scanned.entries if entry.corpus_id == "erc20-control")
    assert control.findings == []
