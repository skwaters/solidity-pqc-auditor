"""Tracked corpus expansion uses recorded usage measurements."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from corpus.expand import CorpusCandidate, admit_corpus_candidates
from corpus.index import (
    CorpusError,
    load_findings_index,
    proportion_without_named_sinks,
    scan_corpus,
    write_findings_index,
)
from corpus.manifest import CorpusManifest, load_corpus_manifest
from corpus.pin import load_upstream_pins
from corpus.publish import DEFAULT_OUTPUT, build_published_index, main

REPO_ROOT = Path(__file__).resolve().parents[1]
SEED = REPO_ROOT / "corpus" / "seed_manifest.json"
TRACKED = REPO_ROOT / "corpus" / "tracked_manifest.json"
RULE = REPO_ROOT / "corpus" / "usage_rule.json"
MEASUREMENTS = REPO_ROOT / "corpus" / "usage_measurements.json"
CANDIDATES = REPO_ROOT / "corpus" / "expansion_candidates.json"
INDEX_PATH = REPO_ROOT / "website" / "data" / "findings_index.json"
PINS = REPO_ROOT / "corpus" / "upstream_pins.json"
HELDOUT_MANIFEST = REPO_ROOT / "evals" / "heldout_dataset" / "manifest.json"
WEBSITE = REPO_ROOT / "website"
NPM_POINT = "https://api.npmjs.org/downloads/point/"
MEASUREMENT_WINDOW = "2026-12-03:2026-12-09"
DECISIONS = {"admitted", "below threshold", "licence not permissive"}
PERMISSIVE_LICENCES = {"MIT", "Apache-2.0", "Apache 2.0", "BSD-3-Clause", "MIT OR Apache-2.0"}
# Vendored before the licence rule was written. No other exception is allowed.
LICENCE_RULE_PREDATES = {"safe-smart-account": "LGPL-3.0-only"}
SEED_IDS = {"openzeppelin-ecdsa", "safe-smart-account", "erc20-control", "openzeppelin-p256"}


def test_recorded_measurements_match_published_sources() -> None:
    measurements = json.loads(MEASUREMENTS.read_text(encoding="utf-8"))
    by_package = {item["package"]: item for item in measurements["packages"]}
    assert by_package["@openzeppelin/contracts"]["downloads"] == 1548557
    assert by_package["@safe-global/safe-contracts"]["downloads"] == 16787
    assert measurements["window_start"] == "2026-12-03"
    assert measurements["window_end"] == "2026-12-09"
    for item in measurements["packages"]:
        assert item["source"].startswith(NPM_POINT), item["package"]
        assert item["source"].endswith("/" + item["package"])
        window = item["source"][len(NPM_POINT) :].split("/", 1)[0]
        assert window in {"last-week", MEASUREMENT_WINDOW}, item["package"]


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


# --- Measurements and the usage rule -----------------------------------------------


def _measurements() -> dict[str, dict[str, Any]]:
    payload = json.loads(MEASUREMENTS.read_text(encoding="utf-8"))
    return {item["package"]: item for item in payload["packages"]}


def _threshold() -> int:
    return int(json.loads(RULE.read_text(encoding="utf-8"))["usage_threshold"])


def _spdx(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if "SPDX-License-Identifier:" in line:
            return line.split("SPDX-License-Identifier:", 1)[1].strip().rstrip("*/ ").strip()
    return ""


def test_each_measurement_has_a_decision_that_follows_the_rule() -> None:
    payload = json.loads(MEASUREMENTS.read_text(encoding="utf-8"))
    rule = json.loads(RULE.read_text(encoding="utf-8"))
    assert payload["window_start"] == rule["measurement_window_start"]
    assert payload["window_end"] == rule["measurement_window_end"]
    assert MEASUREMENT_WINDOW == f"{payload['window_start']}:{payload['window_end']}"
    packages = [item["package"] for item in payload["packages"]]
    assert len(packages) == len(set(packages))
    threshold = _threshold()
    for item in payload["packages"]:
        assert set(item) == {"package", "downloads", "source", "decision"}, item["package"]
        assert isinstance(item["downloads"], int) and item["downloads"] >= 0
        assert item["decision"] in DECISIONS, item["package"]
        if item["decision"] == "below threshold":
            assert item["downloads"] < threshold, item["package"]
        else:
            assert item["downloads"] >= threshold, item["package"]
    decisions = {item["decision"] for item in payload["packages"]}
    assert decisions == DECISIONS


def _package_of(usage_source: str) -> str:
    """``.../point/<window>/<package>`` -> ``<package>``."""
    assert usage_source.startswith(NPM_POINT), usage_source
    window, package = usage_source[len(NPM_POINT) :].split("/", 1)
    assert window in {"last-week", MEASUREMENT_WINDOW}, usage_source
    return package


def test_each_admitted_entry_matches_the_measurement_for_its_package() -> None:
    measurements = _measurements()
    tracked = load_corpus_manifest(TRACKED)
    admitted = [entry for entry in tracked.entries if entry.usage_value is not None]
    assert len(admitted) >= 20
    for entry in admitted:
        assert entry.usage_source is not None
        measurement = measurements[_package_of(entry.usage_source)]
        assert measurement["decision"] == "admitted", entry.corpus_id
        assert entry.usage_value == measurement["downloads"], entry.corpus_id
        assert entry.usage_value >= _threshold()


def test_entries_without_a_measurement_are_the_seed_set_only() -> None:
    tracked = load_corpus_manifest(TRACKED)
    unmeasured = {entry.corpus_id for entry in tracked.entries if entry.usage_value is None}
    assert unmeasured == SEED_IDS


def test_packages_that_were_not_admitted_have_no_tracked_entry() -> None:
    tracked = load_corpus_manifest(TRACKED)
    used = {_package_of(entry.usage_source) for entry in tracked.entries if entry.usage_source}
    measurements = _measurements()
    excluded = [p for p, item in measurements.items() if item["decision"] != "admitted"]
    assert len(excluded) >= 6
    assert used.isdisjoint(excluded)
    assert used <= {p for p, item in measurements.items() if item["decision"] == "admitted"}


@pytest.mark.parametrize("corpus_id", ["semaphore-verifier", "oneinch-ecdsa"])
def test_a_candidate_below_the_threshold_is_rejected(corpus_id: str) -> None:
    rule = json.loads(RULE.read_text(encoding="utf-8"))
    raw = json.loads(CANDIDATES.read_text(encoding="utf-8"))
    candidates = [CorpusCandidate.model_validate(item) for item in raw]
    candidate = next(item for item in candidates if item.corpus_id == corpus_id)
    assert candidate.usage_value is not None and candidate.usage_value < _threshold()
    assert (REPO_ROOT / "corpus" / candidate.local_path).resolve().is_file()
    _, decisions = admit_corpus_candidates(
        load_corpus_manifest(SEED),
        candidates,
        threshold=int(rule["usage_threshold"]),
        usage_signal=str(rule["usage_signal"]),
    )
    decision = next(item for item in decisions if item.corpus_id == corpus_id)
    assert decision.admitted is False
    assert decision.reason == "below usage threshold"
    tracked = load_corpus_manifest(TRACKED)
    assert corpus_id not in {entry.corpus_id for entry in tracked.entries}


def test_a_candidate_at_the_threshold_is_admitted_and_one_below_is_not() -> None:
    def candidate(corpus_id: str, value: int) -> CorpusCandidate:
        return CorpusCandidate(
            corpus_id=corpus_id,
            source_identity=corpus_id,
            public_location="https://example.org/x",
            revision="r1",
            usage_signal="npm weekly downloads of the publishing package",
            local_path="x.sol",
            usage_value=value,
            usage_source=f"{NPM_POINT}{MEASUREMENT_WINDOW}/x",
        )

    _, decisions = admit_corpus_candidates(
        CorpusManifest(),
        [candidate("at", 10000), candidate("under", 9999), candidate("zero", 0)],
        threshold=10000,
        usage_signal="npm weekly downloads of the publishing package",
    )
    assert [(item.corpus_id, item.admitted) for item in decisions] == [
        ("at", True),
        ("under", False),
        ("zero", False),
    ]


# --- Vendored sources --------------------------------------------------------------


def test_every_vendored_source_has_a_permissive_licence() -> None:
    tracked = load_corpus_manifest(TRACKED)
    checked = 0
    for entry in tracked.entries:
        if not entry.local_path.startswith("sources/"):
            continue
        licence = _spdx(REPO_ROOT / "corpus" / entry.local_path)
        expected = LICENCE_RULE_PREDATES.get(entry.corpus_id)
        if expected is not None:
            assert licence == expected, entry.corpus_id
            continue
        assert licence in PERMISSIVE_LICENCES, f"{entry.corpus_id}: {licence!r}"
        checked += 1
    assert checked >= 25


def test_every_vendored_file_belongs_to_a_tracked_entry() -> None:
    tracked = load_corpus_manifest(TRACKED)
    listed = {
        (REPO_ROOT / "corpus" / entry.local_path).resolve()
        for entry in tracked.entries
        if entry.local_path.startswith("sources/")
    }
    on_disk = {path.resolve() for path in (REPO_ROOT / "corpus" / "sources").rglob("*.sol")}
    assert on_disk == listed


def test_tracked_corpus_spans_several_packages() -> None:
    tracked = load_corpus_manifest(TRACKED)
    packages = {_package_of(entry.usage_source) for entry in tracked.entries if entry.usage_source}
    assert len(packages) >= 8
    locations = {entry.public_location for entry in tracked.entries}
    assert len(locations) >= 8
    ids = [entry.corpus_id for entry in tracked.entries]
    assert len(ids) == len(set(ids))
    identities = [(entry.source_identity, entry.revision) for entry in tracked.entries]
    assert len(identities) == len(set(identities))


def test_tracked_sources_are_not_heldout_benchmark_files() -> None:
    """The held-out benchmark stays held out: no upstream file is in both sets."""
    heldout = json.loads(HELDOUT_MANIFEST.read_text(encoding="utf-8"))["sources"]
    heldout_files = {(item["repository"].lower(), item["upstream_path"]) for item in heldout}
    heldout_hashes = {item["sha256"] for item in heldout}
    tracked = {entry.corpus_id: entry for entry in load_corpus_manifest(TRACKED).entries}
    pinned = [pin for pin in load_upstream_pins(PINS).pins if pin.pinned]
    assert len(pinned) >= 25
    for pin in pinned:
        repository = tracked[pin.corpus_id].public_location.removeprefix("https://").lower()
        assert (repository, pin.upstream_path) not in heldout_files, pin.corpus_id
        assert pin.sha256 not in heldout_hashes, pin.corpus_id


def test_every_tracked_entry_with_a_public_file_is_pinned_to_a_tag() -> None:
    tracked = load_corpus_manifest(TRACKED)
    pins = {pin.corpus_id: pin for pin in load_upstream_pins(PINS).pins}
    assert set(pins) == {entry.corpus_id for entry in tracked.entries}
    unpinned = [corpus_id for corpus_id, pin in pins.items() if not pin.pinned]
    assert unpinned == ["groth16-pairing-verifier"]
    for entry in tracked.entries:
        pin = pins[entry.corpus_id]
        if pin.pinned:
            assert pin.tag and pin.commit == entry.revision
            assert pin.commit in entry.local_path
            assert pin.upstream_path is not None
            assert Path(pin.upstream_path).name == Path(entry.local_path).name


# --- Published index and its command -----------------------------------------------


def test_published_index_equals_a_fresh_build() -> None:
    assert DEFAULT_OUTPUT == INDEX_PATH
    fresh = build_published_index()
    assert load_findings_index(INDEX_PATH) == fresh, "run: python -m corpus.publish"
    assert fresh.summary.failed_scans == 0
    assert fresh.summary.successful_scans == len(load_corpus_manifest(TRACKED).entries)


def test_published_index_holds_more_kinds_than_the_seed_set() -> None:
    published = load_findings_index(INDEX_PATH)
    kinds = {finding.primitive_type.value for e in published.entries for finding in e.findings}
    assert {"ECRECOVER", "ECDSA", "P256", "MODEXP_PRECOMPILE", "BN254_PRECOMPILE"} <= kinds
    without = [entry.corpus_id for entry in published.entries if not entry.findings]
    assert "erc20-control" in without
    assert "openzeppelin-merkle-proof" in without
    assert published.summary.repositories_without_named_sinks == len(without)


def _copy_corpus(tmp_path: Path) -> Path:
    corpus = tmp_path / "corpus"
    shutil.copytree(REPO_ROOT / "corpus", corpus)
    golden = tmp_path / "evals" / "golden_dataset"
    golden.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "evals" / "golden_dataset" / "Groth16Verifier.sol", golden)
    return corpus


def test_publish_command_writes_the_scanned_index(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    corpus = _copy_corpus(tmp_path)
    output = tmp_path / "out" / "findings_index.json"
    code = main(
        [
            "--manifest",
            str(corpus / "tracked_manifest.json"),
            "--pins",
            str(corpus / "upstream_pins.json"),
            "--output",
            str(output),
        ]
    )
    assert code == 0
    assert load_findings_index(output) == load_findings_index(INDEX_PATH)
    printed = capsys.readouterr().out
    summary = load_findings_index(output).summary
    assert f"{summary.finding_count} findings in {summary.successful_scans} sources" in printed


def test_publish_command_stops_when_a_vendored_file_changed(tmp_path: Path) -> None:
    corpus = _copy_corpus(tmp_path)
    changed = next((corpus / "sources" / "solady").rglob("P256.sol"))
    changed.write_text(changed.read_text(encoding="utf-8") + "\n// edited\n", encoding="utf-8")
    output = tmp_path / "findings_index.json"
    with pytest.raises(CorpusError, match="hash mismatch"):
        main(
            [
                "--manifest",
                str(corpus / "tracked_manifest.json"),
                "--pins",
                str(corpus / "upstream_pins.json"),
                "--output",
                str(output),
            ]
        )
    assert not output.exists()


def test_publish_command_stops_when_a_pin_is_missing(tmp_path: Path) -> None:
    corpus = _copy_corpus(tmp_path)
    pins_path = corpus / "upstream_pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    pins["pins"] = [pin for pin in pins["pins"] if pin["corpus_id"] != "chainlink-vrf"]
    pins_path.write_text(json.dumps(pins), encoding="utf-8")
    with pytest.raises(CorpusError, match="missing pin records: chainlink-vrf"):
        build_published_index(corpus / "tracked_manifest.json", pins_path)


def test_publish_command_stops_when_a_vendored_file_is_missing(tmp_path: Path) -> None:
    corpus = _copy_corpus(tmp_path)
    next((corpus / "sources" / "optimism").rglob("SafeSigners.sol")).unlink()
    with pytest.raises(CorpusError, match="does not exist"):
        build_published_index(corpus / "tracked_manifest.json", corpus / "upstream_pins.json")


@pytest.mark.parametrize("missing", ["tracked_manifest.json", "upstream_pins.json"])
def test_publish_command_stops_when_an_input_file_is_missing(tmp_path: Path, missing: str) -> None:
    corpus = _copy_corpus(tmp_path)
    (corpus / missing).unlink()
    with pytest.raises(CorpusError):
        build_published_index(corpus / "tracked_manifest.json", corpus / "upstream_pins.json")


def test_written_index_round_trips(tmp_path: Path) -> None:
    index = build_published_index()
    path = tmp_path / "index.json"
    write_findings_index(index, path)
    assert load_findings_index(path) == index
    assert path.read_text(encoding="utf-8") == INDEX_PATH.read_text(encoding="utf-8")


# --- Website wording ---------------------------------------------------------------


def test_website_calls_the_entries_sources_not_repositories() -> None:
    """Regression: each entry is one file, and several come from one repository."""
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    for text in (html, script, (WEBSITE / "findings.html").read_text(encoding="utf-8")):
        assert "tracked repositories" not in text.lower()
    assert "Tracked sources with no named sinks" in html
    assert "Each source is one file" in html
    assert "not Solidity code in general" in html
    assert "tracked sources have no named sinks" in script
    assert '" tracked sources."' in script
    assert "summary.repositories_without_named_sinks" in script
