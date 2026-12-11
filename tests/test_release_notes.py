"""Release notes, changelog and version strings stay in step."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from api.app import API_VERSION, create_app
from mcp.server import SERVER_VERSION

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASES = REPO_ROOT / "docs" / "releases"
NOTES_V010 = RELEASES / "v0.1.0.md"
NOTES_V020 = RELEASES / "v0.2.0.md"

SEMVER = re.compile(r"\d+\.\d+\.\d+")


def _project_version() -> str:
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    assert isinstance(version, str)
    return version


def _changelog_versions() -> list[str]:
    text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    return re.findall(r"^## (\S+)$", text, flags=re.MULTILINE)


def _changelog_bullets(version: str) -> list[str]:
    text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = text.split(f"## {version}\n", 1)[1].split("\n## ", 1)[0]
    return [line for line in section.splitlines() if line.startswith("- ")]


# --- Version strings ---------------------------------------------------------------


def test_project_version_is_a_plain_semantic_version() -> None:
    assert SEMVER.fullmatch(_project_version())


def test_api_and_mcp_server_report_the_project_version() -> None:
    version = _project_version()
    assert API_VERSION == version
    assert SERVER_VERSION == version
    assert create_app().version == version


def test_openapi_document_reports_the_project_version() -> None:
    assert create_app().openapi()["info"]["version"] == _project_version()


# --- Changelog ---------------------------------------------------------------------


def test_changelog_lists_the_project_version_first() -> None:
    versions = _changelog_versions()
    assert versions[0] == _project_version()


def test_changelog_versions_are_unique_and_newest_first() -> None:
    versions = _changelog_versions()
    assert all(SEMVER.fullmatch(version) for version in versions)
    assert len(set(versions)) == len(versions)
    as_numbers = [tuple(int(part) for part in version.split(".")) for version in versions]
    assert as_numbers == sorted(as_numbers, reverse=True)


def test_changelog_keeps_the_first_release() -> None:
    assert "0.1.0" in _changelog_versions()
    assert _changelog_bullets("0.1.0")


def test_every_changelog_version_has_release_notes() -> None:
    for version in _changelog_versions():
        notes = RELEASES / f"v{version}.md"
        assert notes.is_file(), version
        assert notes.read_text(encoding="utf-8").startswith(f"# v{version}\n")


def test_every_release_notes_file_is_in_the_changelog() -> None:
    on_disk = {path.stem.removeprefix("v") for path in RELEASES.glob("v*.md")}
    assert on_disk == set(_changelog_versions())


@pytest.mark.parametrize("version", ["0.1.0", "0.2.0"])
def test_release_notes_repeat_the_changelog_entry(version: str) -> None:
    notes = (RELEASES / f"v{version}.md").read_text(encoding="utf-8")
    bullets = _changelog_bullets(version)
    assert bullets
    for bullet in bullets:
        assert bullet in notes, bullet


# --- v0.1.0 ------------------------------------------------------------------------


def test_v010_release_notes_include_metrics_and_changelog() -> None:
    text = NOTES_V010.read_text(encoding="utf-8")
    assert "100%" in text
    assert "Deterministic sink recall" in text
    assert "Control contract false positives" in text
    assert "Citation line-number accuracy" in text
    assert "0%" in text
    assert "eb08391b7ec6e5988e4dadf73f651971b452c018" in text
    assert "SignatureChecker" in text


# --- v0.2.0 ------------------------------------------------------------------------


def test_v020_release_notes_record_the_golden_results_with_counts() -> None:
    text = NOTES_V020.read_text(encoding="utf-8")
    assert "| Deterministic sink recall | 100% | 10 of 10 fixtures |" in text
    assert "| Control contract false positives | 0% | 0 of 1 control fixture |" in text
    assert "| Citation line-number accuracy | 100% | 20 of 20 citations |" in text


def test_v020_release_notes_record_the_heldout_results_with_counts() -> None:
    text = NOTES_V020.read_text(encoding="utf-8")
    assert "| Sink recall | 92% | 113 of 123 labelled sinks reported |" in text
    assert "| Sink precision | 99% | 113 of 114 findings match a label |" in text
    assert "48 files come from 37 repositories" in text


def test_v020_release_notes_state_the_misses_and_limits() -> None:
    text = NOTES_V020.read_text(encoding="utf-8")
    assert "misses 10 labelled sinks" in text
    assert "one false positive" in text
    assert "evals/heldout_dataset/README.md" in text
    assert "not as an estimate for all Solidity code" in text


def test_v020_miss_counts_add_up() -> None:
    text = NOTES_V020.read_text(encoding="utf-8")
    sentence = text[text.index("misses 10 labelled sinks") :].split(". It reports", 1)[0]
    counts = [int(number) for number in re.findall(r"(?:: |, | and )(\d+) ", sentence)]
    assert counts == [4, 2, 2, 2]
    assert sum(counts) == 10


def test_v020_release_notes_say_how_the_release_is_distributed() -> None:
    text = NOTES_V020.read_text(encoding="utf-8")
    assert "git checkout v0.2.0" in text
    assert "No package is published to a package index." in text
    assert "annotated tag `v0.2.0`" in text


# --- README ------------------------------------------------------------------------


def test_readme_documents_release_publication_command() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    version = _project_version()
    assert f"git checkout v{version}" in readme
    assert f'gh release create v{version} --title "v{version}"' in readme
    assert f"--notes-file docs/releases/v{version}.md --verify-tag" in readme
    assert "docs/releases/v0.1.0.md" in readme
    assert "100% sink recall" in readme
    assert "0% control false positives" in readme
    assert "100% citation line-number accuracy" in readme
    assert "92% sink recall and 99% sink precision" in readme
