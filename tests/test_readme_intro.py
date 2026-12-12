"""The top of the README shows the site: a description, a link and a screenshot."""

from __future__ import annotations

import html as html_text
import re
import struct
from html.parser import HTMLParser
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
HOMEPAGE = REPO_ROOT / "website" / "index.html"
SITE_URL = "https://skwaters.github.io/solidity-pqc-auditor/"
SCREENSHOT = "docs/images/homepage.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_SCREENSHOT_BYTES = 600_000
MAX_SCREENSHOT_WIDTH = 3000


def _intro() -> str:
    """Everything in the README above its first section heading."""
    text = README.read_text(encoding="utf-8")
    return text[: text.index("\n## ")]


def _plain(text: str) -> str:
    return " ".join(html_text.unescape(re.sub(r"<[^>]+>", " ", text)).split())


def _homepage_part(pattern: str) -> str:
    match = re.search(pattern, HOMEPAGE.read_text(encoding="utf-8"), flags=re.DOTALL)
    assert match is not None, pattern
    return _plain(match.group(1))


class _Elements(HTMLParser):
    """The links and images of a piece of HTML, each image with the link around it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.images: list[tuple[dict[str, str | None], str | None]] = []
        self._link: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._link = dict(attrs).get("href")
        if tag == "img":
            self.images.append((dict(attrs), self._link))

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._link = None


def _images(text: str) -> list[tuple[dict[str, str | None], str | None]]:
    parser = _Elements()
    parser.feed(text)
    return parser.images


def _png_size(data: bytes) -> tuple[int, int]:
    """The width and height a PNG file states in its header."""
    if data[:8] != PNG_SIGNATURE or data[12:16] != b"IHDR" or len(data) < 24:
        raise ValueError("not a PNG file")
    width, height = struct.unpack(">II", data[16:24])
    if width == 0 or height == 0:
        raise ValueError("a PNG file cannot be empty")
    return int(width), int(height)


# --- The opening lines ------------------------------------------------------------------------


def test_readme_opens_with_the_project_name() -> None:
    assert _intro().startswith("# solidity-pqc-auditor\n\n")
    assert _intro().count("\n# ") == 0


def test_description_is_the_summary_the_homepage_gives() -> None:
    """The README and the site describe one project, in the same words."""
    summary = _homepage_part(r'<p class="lede">(.*?)</p>')
    assert summary.startswith("PQC Auditor scans Solidity")
    paragraphs = _intro().split("\n\n")
    assert paragraphs[1].startswith(f"**{summary}** ")
    assert "classifies each finding" in paragraphs[1]


def test_site_link_comes_straight_after_the_description() -> None:
    paragraphs = _intro().split("\n\n")
    assert paragraphs[2].startswith(
        f"**Live site: [skwaters.github.io/solidity-pqc-auditor]({SITE_URL})**"
    )
    assert "scanned in your browser" in paragraphs[2]
    assert "Nothing is uploaded." in paragraphs[2]


def test_site_link_is_the_address_the_homepage_declares() -> None:
    declared = re.search(
        r'<meta property="og:url" content="([^"]+)"', HOMEPAGE.read_text(encoding="utf-8")
    )
    assert declared is not None
    assert declared.group(1) == SITE_URL
    assert f"`{SITE_URL}`" in README.read_text(encoding="utf-8")


def test_intro_links_only_to_the_site_the_licence_and_the_badge_targets() -> None:
    targets = set(re.findall(r"\]\(([^)\s]+)\)", _intro()))
    targets |= set(re.findall(r'href="([^"]+)"', _intro()))
    assert targets == {
        SITE_URL,
        "LICENSE",
        "https://img.shields.io/badge/License-MIT-yellow.svg",
        "https://img.shields.io/badge/python-3.11%2B-blue.svg",
        "https://www.python.org/downloads/",
    }


def test_intro_parts_are_in_reading_order() -> None:
    intro = _intro()
    order = [
        intro.index("# solidity-pqc-auditor"),
        intro.index("**PQC Auditor scans Solidity"),
        intro.index("**Live site:"),
        intro.index("<img "),
        intro.index("[![License: MIT]"),
    ]
    assert order == sorted(order)
    assert len(intro.splitlines()) <= 12


# --- The screenshot ---------------------------------------------------------------------------


def test_intro_shows_one_screenshot_that_opens_the_site() -> None:
    ((attributes, link),) = _images(_intro())
    assert attributes["src"] == SCREENSHOT
    assert link == SITE_URL
    assert attributes["width"] == "100%"


def test_screenshot_alt_text_repeats_the_homepage_headline() -> None:
    """The picture shows the headline, so a new headline needs a new picture."""
    ((attributes, _link),) = _images(_intro())
    alt = attributes["alt"]
    assert alt is not None
    assert _homepage_part(r"<h1>(.*?)</h1>") in alt
    assert alt.startswith("The PQC Auditor homepage.")
    card = _homepage_part(r'<figure class="cite" aria-label="([^"]+)"')
    assert card == "Sample finding from ECDSA.sol"
    assert "ECDSA.sol" in alt
    assert '"' not in alt


def test_screenshot_file_is_a_png_of_a_sensible_size() -> None:
    data = (REPO_ROOT / SCREENSHOT).read_bytes()
    width, height = _png_size(data)
    assert 1200 <= width <= MAX_SCREENSHOT_WIDTH
    assert width * 9 == height * 16
    assert 20_000 < len(data) < MAX_SCREENSHOT_BYTES


def test_screenshot_is_the_only_file_in_the_images_directory() -> None:
    directory = (REPO_ROOT / SCREENSHOT).parent
    assert sorted(path.name for path in directory.iterdir()) == ["homepage.png"]


def test_readme_images_with_a_relative_address_exist() -> None:
    text = README.read_text(encoding="utf-8")
    sources = [attributes["src"] for attributes, _link in _images(text)]
    sources += re.findall(r"!\[[^\]]*\]\(([^)\s]+)\)", text)
    assert SCREENSHOT in sources
    for source in sources:
        assert source is not None
        if not source.startswith("https://"):
            assert not source.startswith(("/", "http:", "data:")) and ".." not in source, source
            assert (REPO_ROOT / source).is_file(), source


# --- The helpers ------------------------------------------------------------------------------


def _png(width: int, height: int) -> bytes:
    return PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", width, height)


@pytest.mark.parametrize(("width", "height"), [(1, 1), (2560, 1440), (1200, 630)])
def test_png_size_is_read_from_the_header(width: int, height: int) -> None:
    assert _png_size(_png(width, height) + b"\x08\x02\x00\x00\x00") == (width, height)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"GIF89a" + b"\x00" * 30,
        b"\xff\xd8\xff\xe0" + b"\x00" * 30,
        PNG_SIGNATURE,
        PNG_SIGNATURE + b"\x00" * 8,
        PNG_SIGNATURE + struct.pack(">I", 13) + b"IDAT" + b"\x00" * 8,
        _png(0, 10),
        _png(10, 0),
        _png(10, 10)[:20],
        b"<svg xmlns='http://www.w3.org/2000/svg'/>",
    ],
)
def test_file_that_is_not_a_png_is_rejected(data: bytes) -> None:
    with pytest.raises(ValueError):
        _png_size(data)


def test_images_are_read_with_the_link_around_them() -> None:
    found = _images('<a href="x"><img src="a.png" alt="A"></a><img src="b.png"><a href="y">t</a>')
    assert [(attributes["src"], link) for attributes, link in found] == [
        ("a.png", "x"),
        ("b.png", None),
    ]
    assert _images("no pictures here") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<b>a</b>\n   b", "a b"),
        ("x &amp; y", "x & y"),
        ("  spaced   out  ", "spaced out"),
        ("", ""),
    ],
)
def test_text_is_compared_without_markup_or_extra_spaces(text: str, expected: str) -> None:
    assert _plain(text) == expected
