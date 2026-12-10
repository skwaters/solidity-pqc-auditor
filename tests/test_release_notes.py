"""Release notes for v0.1.0 include changelog and golden-eval results."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
NOTES = REPO_ROOT / "docs" / "releases" / "v0.1.0.md"


def test_v010_release_notes_include_metrics_and_changelog() -> None:
    text = NOTES.read_text(encoding="utf-8")
    assert "100%" in text
    assert "Deterministic sink recall" in text
    assert "Control contract false positives" in text
    assert "Citation line-number accuracy" in text
    assert "0%" in text
    assert "eb08391b7ec6e5988e4dadf73f651971b452c018" in text
    assert "SignatureChecker" in text


def test_readme_documents_release_publication_command() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "gh release create v0.1.0" in readme
    assert "--verify-tag" in readme
    assert "docs/releases/v0.1.0.md" in readme
    assert "100% sink recall" in readme
    assert "0% control false positives" in readme
    assert "100% citation line-number accuracy" in readme
