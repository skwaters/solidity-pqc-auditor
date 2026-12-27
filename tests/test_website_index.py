"""Tests for published website index counts and motion fallbacks."""

from __future__ import annotations

import json
import re
from pathlib import Path

from corpus.index import proportion_without_named_sinks, scan_corpus
from pipeline.audit import build_scan_only_report
from scanner.sink_scanner import scan_solidity_file

REPO_ROOT = Path(__file__).resolve().parents[1]
SEED = REPO_ROOT / "corpus" / "seed_manifest.json"
TRACKED = REPO_ROOT / "corpus" / "tracked_manifest.json"
INDEX_PATH = REPO_ROOT / "website" / "data" / "findings_index.json"
WEBSITE = REPO_ROOT / "website"


def test_published_index_matches_seed_scan_counts() -> None:
    scanned = scan_corpus(TRACKED)
    published = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    assert published["summary"]["finding_count"] == scanned.summary.finding_count
    published_rows = sum(len(entry["findings"]) for entry in published["entries"])
    assert published_rows == published["summary"]["finding_count"]
    recomputed = proportion_without_named_sinks(scanned)
    assert (
        published["summary"]["percent_without_named_sinks"]
        == recomputed.percent_without_named_sinks
    )
    assert (
        published["summary"]["repositories_without_named_sinks"]
        == recomputed.repositories_without_named_sinks
    )
    assert published["summary"]["successful_scans"] == recomputed.successful_scans


def test_findings_page_has_empty_and_error_states() -> None:
    html = (WEBSITE / "findings.html").read_text(encoding="utf-8")
    assert 'id="index-empty"' in html
    assert 'id="index-error"' in html
    assert 'id="index-total"' in html
    assert "Unclassified" in (WEBSITE / "index.js").read_text(encoding="utf-8")


def test_homepage_graphic_and_share_bar_exist() -> None:
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert 'id="corpus-map"' in html
    assert 'id="share-bar"' in html
    assert "prefers-reduced-motion" in css
    assert ".share-fill" in css
    assert "renderCorpusMap(index);" in script
    assert "not a full security proof" in html


def test_homepage_graphic_is_drawn_once_and_does_not_move() -> None:
    """Regression: a canvas above the headline replayed its animation on every load."""
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    for moving in ("requestAnimationFrame", "setInterval", "setTimeout", "canvas", ".animate("):
        assert moving not in script, moving
    for page in WEBSITE.glob("*.html"):
        assert "<canvas" not in page.read_text(encoding="utf-8"), page.name


def test_auditor_page_scans_in_the_browser() -> None:
    script = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    assert "scan-worker.mjs" in script
    assert '<script src="auditor.js"></script>' in html
    # The page runs the project's scanner, not a second one written in JavaScript.
    assert "const PATTERNS" not in script
    # The one place the script names a primitive is a sentence it shows, not a pattern.
    assert script.count("ecrecover") == 1
    assert '"This line uses ecrecover to multiply a secp256k1 point' in script
    assert "RegExp" not in script and ".match(" not in script
    assert "127.0.0.1" not in script
    assert "The scan runs in your browser" in html
    assert "samples/${" in script


SCORED_SAMPLES = (
    "ECDSA.sol",
    "Safe.sol",
    "ERC20.sol",
    "P256.sol",
    "SignatureChecker.sol",
    "RSA.sol",
    "Groth16Verifier.sol",
    "BLS12Verifier.sol",
    "Modexp.sol",
    "ERC20Permit.sol",
    "CompatibilityFallbackHandler.sol",
)


# Samples that are copies of a tracked source: sample name -> (corpus folder, revision).
TRACKED_SAMPLES = {
    "ValidatorAnnounce.sol": ("hyperlane-monorepo", "e2801570c5ea3b14151c073a41577178047ffe41"),
    "Forwarder.sol": ("thirdweb-contracts", "5c96c223f53a6b3e9c9db2c0a8d1766727d901c1"),
    "OCR2Base.sol": ("chainlink-evm", "e162754ee3348c8c44a691669f710a06761dd67f"),
}
ALL_SAMPLES = (*SCORED_SAMPLES, *TRACKED_SAMPLES)


def test_a_tracked_sample_has_the_bytes_of_its_tracked_source() -> None:
    """The two cannot drift apart: a sample that differs takes no stored answer."""
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    for name, (folder, revision) in TRACKED_SAMPLES.items():
        assert f'<option value="{name}">{name}</option>' in html
        tracked = REPO_ROOT / "corpus" / "sources" / folder / revision / name
        assert (WEBSITE / "samples" / name).read_bytes() == tracked.read_bytes()
    assert len(re.findall(r'<option value="[^"]+"', html)) == len(ALL_SAMPLES) == 14


def test_auditor_lists_scored_golden_samples() -> None:
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    for name in SCORED_SAMPLES:
        assert f'value="{name}"' in html
        sample = WEBSITE / "samples" / name
        golden = REPO_ROOT / "evals" / "golden_dataset" / name
        assert sample.is_file()
        assert sample.read_text(encoding="utf-8") == golden.read_text(encoding="utf-8")


def test_auditor_sample_files_are_solidity_sources() -> None:
    samples = sorted((WEBSITE / "samples").glob("*.sol"))
    assert {path.name for path in samples} == set(ALL_SAMPLES)
    assert all(path.read_text(encoding="utf-8").strip() for path in samples)


def test_stored_sample_scans_match_website_samples() -> None:
    published = json.loads((WEBSITE / "data" / "sample_scans.json").read_text(encoding="utf-8"))
    assert set(published) == set(ALL_SAMPLES)
    for name in ALL_SAMPLES:
        expected = json.loads(
            build_scan_only_report(
                scan_solidity_file(str(WEBSITE / "samples" / name))
            ).model_dump_json()
        )
        assert published[name]["summary"] == expected["summary"]
        assert len(published[name]["findings"]) == len(expected["findings"])
        for actual, wanted in zip(published[name]["findings"], expected["findings"], strict=True):
            assert actual["line_number"] == wanted["line_number"]
            assert actual["matched_pattern"] == wanted["matched_pattern"]
            assert actual["sink_line"] == wanted["sink_line"]
            assert actual["context_window"] == wanted["context_window"]
            assert actual["primitive_type"] == wanted["primitive_type"]
            assert actual["file_path"].endswith(name)


def test_stored_sample_scans_cover_empty_and_cited_results() -> None:
    published = json.loads((WEBSITE / "data" / "sample_scans.json").read_text(encoding="utf-8"))
    assert published["ERC20.sol"]["findings"] == []
    ecdsa = published["ECDSA.sol"]["findings"]
    assert any(
        item["line_number"] == 148 and item["matched_pattern"] == "ecrecover" for item in ecdsa
    )
    assert all(item["usage_category"] == "OTHER" for item in ecdsa)
    assert all(item["migration_difficulty"] == "UNKNOWN" for item in ecdsa)


def test_auditor_uses_stored_sample_scans_when_the_scanner_cannot_start() -> None:
    script = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    assert "data/sample_scans.json" in script
    assert "storedSampleFindings" in script
    assert "name !== PASTED_NAME" in script
    assert "Samples show a stored result" in html


def test_pages_workflow_publishes_website_directory() -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "path: website" in workflow
    assert "actions/deploy-pages@v4" in workflow
    assert "branches: [main]" in workflow
    assert "--live" not in workflow
    assert (WEBSITE / ".nojekyll").is_file()
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "https://skwaters.github.io/solidity-pqc-auditor/" in readme


def test_published_index_p256_findings_are_present() -> None:
    published = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    p256 = next(
        entry for entry in published["entries"] if entry["corpus_id"] == "openzeppelin-p256"
    )
    assert p256["findings"]
    control = next(entry for entry in published["entries"] if entry["corpus_id"] == "erc20-control")
    assert control["findings"] == []
