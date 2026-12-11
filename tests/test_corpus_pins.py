"""Tests for upstream corpus revision pinning."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from corpus.index import scan_corpus, write_findings_index
from corpus.manifest import CorpusEntry, CorpusError, CorpusManifest, load_corpus_manifest
from corpus.pin import (
    UpstreamPin,
    UpstreamPinSet,
    apply_upstream_pin,
    apply_upstream_pins,
    file_sha256,
    load_upstream_pins,
    require_pinned_source,
    verify_tracked_pins,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS = REPO_ROOT / "corpus"
TRACKED = CORPUS / "tracked_manifest.json"
PINS = CORPUS / "upstream_pins.json"
INDEX_PATH = REPO_ROOT / "website" / "data" / "findings_index.json"
GOLDEN = REPO_ROOT / "evals" / "golden_dataset"
OZ_COMMIT = "69c8def5f222ff96f2b5beff05dfba996368aa79"
SAFE_COMMIT = "bf943f80fec5ac647159d26161446ac5d716a294"


def _pin(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "corpus_id": "demo",
        "pinned": True,
        "reason": "upstream source",
        "local_path": "Demo.sol",
        "upstream_path": "contracts/Demo.sol",
        "tag": "v1.0.0",
        "commit": "a" * 40,
        "sha256": "b" * 64,
    }
    payload.update(overrides)
    return payload


def test_tracked_entries_record_upstream_revisions() -> None:
    manifest = load_corpus_manifest(TRACKED)
    pins = load_upstream_pins(PINS)
    verify_tracked_pins(manifest, pins, manifest_dir=CORPUS)
    by_id = {entry.corpus_id: entry for entry in manifest.entries}
    assert by_id["openzeppelin-ecdsa"].revision == OZ_COMMIT
    assert by_id["safe-smart-account"].revision == SAFE_COMMIT
    assert by_id["openzeppelin-ecdsa"].local_path.startswith("sources/")
    assert by_id["groth16-pairing-verifier"].revision == "eval-fixture-v1"
    assert by_id["groth16-pairing-verifier"].local_path.endswith("Groth16Verifier.sol")
    assert (GOLDEN / "ECDSA.sol").is_file()
    assert (GOLDEN / "SignatureChecker.sol").is_file()


def test_pinned_sources_match_recorded_hashes() -> None:
    pins = load_upstream_pins(PINS)
    for pin in pins.pins:
        if not pin.pinned:
            continue
        path = CORPUS / pin.local_path
        assert path.is_file()
        assert pin.sha256 is not None
        assert file_sha256(path) == pin.sha256
        assert pin.commit is not None
        assert pin.commit in pin.local_path


def test_missing_upstream_file_raises(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match="does not exist"):
        require_pinned_source(tmp_path / "missing.sol")


def test_hash_mismatch_raises(tmp_path: Path) -> None:
    source = tmp_path / "Demo.sol"
    source.write_text("pragma solidity ^0.8.0;\n", encoding="utf-8")
    with pytest.raises(CorpusError, match="hash mismatch"):
        require_pinned_source(source, expected_sha256="c" * 64)


def test_apply_pin_updates_revision_and_path(tmp_path: Path) -> None:
    source = tmp_path / "Demo.sol"
    source.write_text("pragma solidity ^0.8.0;\ncontract Demo {}\n", encoding="utf-8")
    digest = file_sha256(source)
    entry = CorpusEntry(
        corpus_id="demo",
        source_identity="Demo",
        public_location="https://example.invalid/demo",
        revision="golden-v1",
        usage_signal="fixture",
        local_path="../evals/golden_dataset/ECDSA.sol",
    )
    pin = UpstreamPin.model_validate(_pin(sha256=digest, local_path="Demo.sol"))
    updated = apply_upstream_pin(entry, pin, manifest_dir=tmp_path)
    assert updated.revision == "a" * 40
    assert updated.local_path == "Demo.sol"
    assert updated.usage_signal == "fixture"


def test_unpinned_entry_stays_unchanged(tmp_path: Path) -> None:
    entry = CorpusEntry(
        corpus_id="groth16-pairing-verifier",
        source_identity="BN254 pairing verifier fixture",
        public_location="https://github.com/OpenZeppelin/openzeppelin-contracts",
        revision="eval-fixture-v1",
        usage_signal="fixture",
        local_path="../evals/golden_dataset/Groth16Verifier.sol",
    )
    pin = UpstreamPin.model_validate(
        {
            "corpus_id": "groth16-pairing-verifier",
            "pinned": False,
            "reason": "No upstream source file exists for this local evaluation fixture",
            "local_path": "../evals/golden_dataset/Groth16Verifier.sol",
        }
    )
    updated = apply_upstream_pin(entry, pin, manifest_dir=tmp_path)
    assert updated == entry


def test_apply_pins_leaves_unknown_entries(tmp_path: Path) -> None:
    entry = CorpusEntry(
        corpus_id="other",
        source_identity="Other",
        public_location="https://example.invalid/other",
        revision="rev-1",
        usage_signal="fixture",
        local_path="Other.sol",
    )
    manifest = CorpusManifest(entries=[entry])
    updated = apply_upstream_pins(manifest, UpstreamPinSet(pins=[]), manifest_dir=tmp_path)
    assert updated.entries[0] == entry


def test_apply_pin_rejects_corpus_id_mismatch(tmp_path: Path) -> None:
    entry = CorpusEntry(
        corpus_id="demo",
        source_identity="Demo",
        public_location="https://example.invalid/demo",
        revision="rev-1",
        usage_signal="fixture",
        local_path="Demo.sol",
    )
    pin = UpstreamPin.model_validate(_pin(corpus_id="other"))
    with pytest.raises(CorpusError, match="does not match"):
        apply_upstream_pin(entry, pin, manifest_dir=tmp_path)


def test_apply_pin_missing_source_raises(tmp_path: Path) -> None:
    entry = CorpusEntry(
        corpus_id="demo",
        source_identity="Demo",
        public_location="https://example.invalid/demo",
        revision="rev-1",
        usage_signal="fixture",
        local_path="Demo.sol",
    )
    pin = UpstreamPin.model_validate(_pin())
    with pytest.raises(CorpusError, match="does not exist"):
        apply_upstream_pin(entry, pin, manifest_dir=tmp_path)


@pytest.mark.parametrize(
    "overrides",
    [
        {"corpus_id": ""},
        {"reason": "   "},
        {"local_path": ""},
        {"commit": "abc"},
        {"commit": "A" * 40},
        {"sha256": "xyz"},
        {"tag": ""},
        {"upstream_path": "  "},
        {"commit": None},
    ],
)
def test_pin_rejects_invalid_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        UpstreamPin.model_validate(_pin(**overrides))


def test_unpinned_record_rejects_upstream_fields() -> None:
    with pytest.raises(ValidationError):
        UpstreamPin.model_validate(
            {
                "corpus_id": "groth16-pairing-verifier",
                "pinned": False,
                "reason": "local fixture",
                "local_path": "Groth16Verifier.sol",
                "tag": "v1.0.0",
            }
        )


def test_pin_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        UpstreamPin.model_validate(_pin(stars=1))


def test_pin_round_trip() -> None:
    pin = UpstreamPin.model_validate(_pin())
    restored = UpstreamPin.model_validate_json(pin.model_dump_json())
    assert restored == pin


def test_missing_pin_file_raises(tmp_path: Path) -> None:
    with pytest.raises(CorpusError, match="do not exist"):
        load_upstream_pins(tmp_path / "missing.json")


def test_invalid_pin_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(CorpusError, match="invalid upstream pins"):
        load_upstream_pins(path)


def test_verify_rejects_revision_mismatch() -> None:
    manifest = load_corpus_manifest(TRACKED)
    pins = load_upstream_pins(PINS)
    changed = manifest.model_copy(
        update={
            "entries": [
                manifest.entries[0].model_copy(update={"revision": "golden-v1"}),
                *manifest.entries[1:],
            ]
        }
    )
    with pytest.raises(CorpusError, match="does not match pin"):
        verify_tracked_pins(changed, pins, manifest_dir=CORPUS)


def test_verify_rejects_missing_pin_record() -> None:
    manifest = load_corpus_manifest(TRACKED)
    with pytest.raises(CorpusError, match="missing pin records"):
        verify_tracked_pins(manifest, UpstreamPinSet(pins=[]), manifest_dir=CORPUS)


def test_published_index_matches_pinned_tracked_scan(tmp_path: Path) -> None:
    scanned = scan_corpus(TRACKED)
    published = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    assert published["summary"] == scanned.summary.model_dump(mode="json")
    assert published["summary"]["finding_count"] == scanned.summary.finding_count
    revisions = {entry.corpus_id: entry.revision for entry in scanned.entries}
    assert revisions["openzeppelin-ecdsa"] == OZ_COMMIT
    assert revisions["groth16-pairing-verifier"] == "eval-fixture-v1"
    written = tmp_path / "index.json"
    write_findings_index(scanned, written)
    tracked = load_corpus_manifest(TRACKED)
    assert len(tracked.entries) >= 7
    written_summary = json.loads(written.read_text(encoding="utf-8"))["summary"]
    assert written_summary["successful_scans"] == len(tracked.entries)
