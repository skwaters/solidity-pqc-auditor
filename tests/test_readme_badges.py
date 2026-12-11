"""The README badges render as images and the license they name is in the repo."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
LICENSE = REPO_ROOT / "LICENSE"

# [![alt](image-url)](link-target)
BADGE_PATTERN = re.compile(r"\[!\[(?P<alt>[^\]]*)\]\((?P<image>[^)\s]+)\)\]\((?P<target>[^)\s]+)\)")
SHIELDS_BADGE_PREFIX = "https://img.shields.io/badge/"


def _readme_badges() -> list[dict[str, str]]:
    text = README.read_text(encoding="utf-8")
    return [match.groupdict() for match in BADGE_PATTERN.finditer(text)]


def _is_badge_image(url: str) -> bool:
    return url.startswith(SHIELDS_BADGE_PREFIX) and len(url) > len(SHIELDS_BADGE_PREFIX)


def test_readme_has_license_and_python_badges() -> None:
    alts = [badge["alt"] for badge in _readme_badges()]
    assert alts == ["License: MIT", "Python 3.11+"]


def test_readme_badge_images_are_shields_badge_urls() -> None:
    badges = _readme_badges()
    assert badges
    for badge in badges:
        assert _is_badge_image(badge["image"]), badge


@pytest.mark.parametrize(
    "url",
    [
        "https://shields.io",
        "https://shields.io/",
        "https://img.shields.io",
        "https://img.shields.io/badge/",
        "http://img.shields.io/badge/License-MIT-yellow.svg",
        "",
    ],
)
def test_homepage_and_empty_urls_are_not_badge_images(url: str) -> None:
    assert not _is_badge_image(url)


def test_readme_badge_images_are_distinct() -> None:
    images = [badge["image"] for badge in _readme_badges()]
    assert len(set(images)) == len(images)


def test_license_badge_names_the_mit_license_and_links_to_the_file() -> None:
    badge = next(badge for badge in _readme_badges() if badge["alt"] == "License: MIT")
    assert badge["image"] == "https://img.shields.io/badge/License-MIT-yellow.svg"
    assert badge["target"] == "LICENSE"
    assert (REPO_ROOT / badge["target"]).is_file()


def test_python_badge_matches_the_required_python_version() -> None:
    badge = next(badge for badge in _readme_badges() if badge["alt"] == "Python 3.11+")
    assert badge["image"] == "https://img.shields.io/badge/python-3.11%2B-blue.svg"
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'requires-python = ">=3.11"' in pyproject


def test_relative_badge_targets_exist() -> None:
    for badge in _readme_badges():
        target = badge["target"]
        if not target.startswith(("http://", "https://")):
            assert (REPO_ROOT / target).is_file(), target


def test_license_file_is_the_mit_license() -> None:
    text = LICENSE.read_text(encoding="utf-8")
    assert text.startswith("MIT License\n")
    assert re.search(r"^Copyright \(c\) \d{4} \S.*$", text, flags=re.MULTILINE)
    assert "Permission is hereby granted, free of charge" in text
    assert "The above copyright notice and this permission notice shall be included" in text
    assert 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND' in text


def test_readme_license_section_matches_the_license_file() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "This project is licensed under the MIT License." in readme
    assert LICENSE.read_text(encoding="utf-8").startswith("MIT License")
