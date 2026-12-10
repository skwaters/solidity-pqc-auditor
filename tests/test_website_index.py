"""Tests for published website index counts and motion fallbacks."""

from __future__ import annotations

import json
from pathlib import Path

from corpus.index import proportion_without_named_sinks, scan_corpus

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


def test_homepage_animation_and_share_bar_exist() -> None:
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert 'id="opening-scene"' in html
    assert 'id="share-bar"' in html
    assert "prefers-reduced-motion" in css
    assert ".share-fill" in css
    assert "prefers-reduced-motion" in script
    assert "not a full security proof" in html


def test_auditor_page_uses_audit_api() -> None:
    script = (WEBSITE / "site.js").read_text(encoding="utf-8")
    html = (WEBSITE / "auditor.html").read_text(encoding="utf-8")
    assert "http://127.0.0.1:8000/audit" in script
    assert "scanViaApi" in script
    assert "const PATTERNS" not in script
    assert "scanSource" not in script
    assert "audit API" in html


def test_published_index_p256_findings_are_present() -> None:
    published = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    p256 = next(
        entry for entry in published["entries"] if entry["corpus_id"] == "openzeppelin-p256"
    )
    assert p256["findings"]
    control = next(entry for entry in published["entries"] if entry["corpus_id"] == "erc20-control")
    assert control["findings"] == []
