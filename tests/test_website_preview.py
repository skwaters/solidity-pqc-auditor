"""Link-preview tags and icons on the published pages."""

from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
PAGE_NAMES = sorted(page.name for page in WEBSITE.glob("*.html"))

SITE_URL = "https://skwaters.github.io/solidity-pqc-auditor/"
SITE_NAME = "PQC Auditor"
PREVIEW_IMAGE = "og-image.png"
PREVIEW_SIZE = (1200, 630)
# Some link-preview crawlers skip an image above a few hundred kilobytes.
PREVIEW_MAX_BYTES = 300_000

PNG_ICON = "favicon-32.png"
SVG_ICON = "favicon.svg"
TOUCH_ICON = "apple-touch-icon.png"
ICON_SIZES = {PNG_ICON: (32, 32), TOUCH_ICON: (180, 180)}

# Every key a page must carry exactly once. og:* keys use the property attribute.
PREVIEW_KEYS = (
    "og:type",
    "og:site_name",
    "og:title",
    "og:description",
    "og:url",
    "og:image",
    "og:image:type",
    "og:image:width",
    "og:image:height",
    "og:image:alt",
    "twitter:card",
)

SVG_NAMESPACE = "http://www.w3.org/2000/svg"
SVG_ALLOWED_TAGS = {"svg", "title", "rect"}
SVG_ALLOWED_ATTRIBUTES = {"viewBox", "x", "y", "width", "height", "fill"}


class _Head(HTMLParser):
    """Collect a page's title, meta tags and link tags."""

    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self.metas: list[tuple[str, str, str]] = []
        self.links: list[dict[str, str | None]] = []
        self.headings: list[str] = []
        self._open: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        named = dict(attrs)
        if tag == "meta":
            for kind in ("property", "name"):
                key = named.get(kind)
                if key is not None:
                    self.metas.append((kind, key, named.get("content") or ""))
        if tag == "link":
            self.links.append(named)
        if tag in {"title", "h1"}:
            self._open = tag
            if tag == "h1":
                self.headings.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag == self._open:
            self._open = None

    def handle_data(self, data: str) -> None:
        if self._open == "title":
            self.title += data
        if self._open == "h1":
            self.headings[-1] += data


def _head(text: str) -> _Head:
    head = _Head()
    head.feed(text)
    return head


def _page_text(name: str) -> str:
    return (WEBSITE / name).read_text(encoding="utf-8")


def _page_url(name: str) -> str:
    return SITE_URL if name == "index.html" else SITE_URL + name


def _preview_problems(text: str, name: str) -> list[str]:
    """Say what is wrong with one page's preview tags. An empty list means nothing."""
    head = _head(text)
    problems: list[str] = []
    values: dict[str, str] = {}
    for key in PREVIEW_KEYS:
        kind = "property" if key.startswith("og:") else "name"
        found = [content for _kind, found_key, content in head.metas if found_key == key]
        kinds = {found_kind for found_kind, found_key, _content in head.metas if found_key == key}
        if len(found) != 1:
            problems.append(f"{key} appears {len(found)} times")
            continue
        if kinds != {kind}:
            problems.append(f"{key} is not given with the {kind} attribute")
        if not found[0] or found[0] != found[0].strip():
            problems.append(f"{key} is empty or padded")
        values[key] = found[0]
    described = [content for _kind, key, content in head.metas if key == "description"]
    expected = {
        "og:type": "website",
        "og:site_name": SITE_NAME,
        "og:title": head.title.strip(),
        "og:description": described[0] if len(described) == 1 else None,
        "og:url": _page_url(name),
        "og:image": SITE_URL + PREVIEW_IMAGE,
        "og:image:type": "image/png",
        "og:image:width": str(PREVIEW_SIZE[0]),
        "og:image:height": str(PREVIEW_SIZE[1]),
        "twitter:card": "summary_large_image",
    }
    for key, want in expected.items():
        if key in values and values[key] != want:
            problems.append(f"{key} is {values[key]!r}, expected {want!r}")
    return problems


def _icon_problems(text: str) -> list[str]:
    """Say what is wrong with one page's icon links. An empty list means nothing."""
    links = _head(text).links
    icons = [link for link in links if link.get("rel") == "icon"]
    touch = [link for link in links if link.get("rel") == "apple-touch-icon"]
    problems: list[str] = []
    expected_icons = [
        {"rel": "icon", "href": PNG_ICON, "type": "image/png", "sizes": "32x32"},
        {"rel": "icon", "href": SVG_ICON, "type": "image/svg+xml"},
    ]
    # The SVG comes last: a browser that takes both uses the last one it can show.
    if icons != expected_icons:
        problems.append(f"icon links are {icons}")
    if touch != [{"rel": "apple-touch-icon", "href": TOUCH_ICON}]:
        problems.append(f"touch icon links are {touch}")
    return problems


def _png_size(data: bytes) -> tuple[int, int]:
    """Read the width and height from a PNG file's first chunk."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    if len(data) < 24 or data[12:16] != b"IHDR":
        raise ValueError("PNG file has no header chunk")
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def _svg_problems(text: str) -> list[str]:
    """Say what in an SVG could run code or load something. An empty list means nothing."""
    problems: list[str] = []
    lowered = text.lower()
    for marker in ("<!doctype", "<!entity", "<?xml-stylesheet"):
        if marker in lowered:
            problems.append(f"holds {marker}")
    if problems:
        return problems
    root = ET.fromstring(text)
    if root.tag != f"{{{SVG_NAMESPACE}}}svg":
        problems.append(f"root is {root.tag}")
    for element in root.iter():
        tag = element.tag.removeprefix(f"{{{SVG_NAMESPACE}}}")
        if tag not in SVG_ALLOWED_TAGS:
            problems.append(f"element {tag}")
        for attribute, value in element.attrib.items():
            if attribute not in SVG_ALLOWED_ATTRIBUTES:
                problems.append(f"attribute {attribute}")
            if "(" in value or ":" in value:
                problems.append(f"value {value}")
    return problems


def _replace_once(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, old
    return text.replace(old, new)


# --- Preview tags ------------------------------------------------------------------------------


def test_there_are_pages_to_check() -> None:
    assert set(PAGE_NAMES) >= {"index.html", "findings.html", "auditor.html", "method.html"}


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_has_its_preview_tags(name: str) -> None:
    assert _preview_problems(_page_text(name), name) == []


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_preview_repeats_a_real_title_and_description(name: str) -> None:
    head = _head(_page_text(name))
    values = {key: content for _kind, key, content in head.metas}
    assert SITE_NAME in values["og:title"]
    assert len(values["og:description"]) >= 40
    assert values["description"] == values["og:description"]


def test_each_page_has_its_own_preview_url_and_title() -> None:
    urls = set()
    titles = set()
    for name in PAGE_NAMES:
        values = {key: content for _kind, key, content in _head(_page_text(name)).metas}
        urls.add(values["og:url"])
        titles.add(values["og:title"])
    assert len(urls) == len(PAGE_NAMES)
    assert len(titles) == len(PAGE_NAMES)


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_preview_urls_point_only_at_the_published_site(name: str) -> None:
    for _kind, key, content in _head(_page_text(name)).metas:
        if re.match(r"https?:|//", content):
            assert key in {"og:url", "og:image"}, key
            assert content.startswith(SITE_URL), content
            assert (WEBSITE / (content.removeprefix(SITE_URL) or "index.html")).is_file()


def test_site_url_is_the_one_the_readme_gives() -> None:
    assert f"`{SITE_URL}`" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")


def test_preview_alt_text_repeats_the_homepage_headline() -> None:
    """The image shows the headline, so a new headline needs a new image."""
    head = _head(_page_text("index.html"))
    (headline,) = head.headings
    values = {key: content for _kind, key, content in head.metas}
    assert headline.strip() in values["og:image:alt"]
    assert values["og:image:alt"].startswith(SITE_NAME)


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_every_page_gives_the_same_image_alt_text(name: str) -> None:
    values = {key: content for _kind, key, content in _head(_page_text(name)).metas}
    home = {key: content for _kind, key, content in _head(_page_text("index.html")).metas}
    assert values["og:image:alt"] == home["og:image:alt"]


_TAG = '<meta property="og:title" content="Docs · PQC Auditor" />'


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        (_TAG, "", "og:title appears 0 times"),
        (_TAG, _TAG + _TAG, "og:title appears 2 times"),
        (_TAG, '<meta name="og:title" content="Docs · PQC Auditor" />', "og:title is not given"),
        (_TAG, '<meta property="og:title" content="Docs" />', "og:title is 'Docs'"),
        (_TAG, '<meta property="og:title" content="" />', "og:title is empty or padded"),
        (_TAG, '<meta property="og:title" />', "og:title is empty or padded"),
        (
            _TAG,
            '<meta property="og:title" content=" Docs · PQC Auditor" />',
            "og:title is empty or padded",
        ),
        ("<title>Docs · PQC Auditor</title>", "<title>Guide</title>", "og:title is"),
        ('content="website"', 'content="article"', "og:type is 'article'"),
        ('og:site_name" content="PQC Auditor"', 'og:site_name" content="PQC"', "og:site_name is"),
        (
            'name="description" content="CLI commands',
            'name="description" content="Commands',
            "og:description is",
        ),
        ("auditor/docs.html", "auditor/method.html", "og:url is"),
        ('og:url" content="https://', 'og:url" content="http://', "og:url is"),
        (f'content="{SITE_URL}og-image.png"', 'content="og-image.png"', "og:image is"),
        (
            f'content="{SITE_URL}og-image.png"',
            'content="https://example.com/og-image.png"',
            "og:image is",
        ),
        ('content="image/png" />', 'content="image/jpeg" />', "og:image:type is"),
        ('content="1200"', 'content="1201"', "og:image:width is"),
        ('content="630"', 'content="600"', "og:image:height is"),
        ('<meta name="twitter:card"', '<meta name="twitter:note"', "twitter:card appears 0"),
        ('content="summary_large_image"', 'content="summary"', "twitter:card is 'summary'"),
        (
            '<meta name="twitter:card"',
            '<meta property="twitter:card"',
            "twitter:card is not given with the name attribute",
        ),
    ],
)
def test_a_wrong_preview_tag_is_reported(old: str, new: str, problem: str) -> None:
    changed = _replace_once(_page_text("docs.html"), old, new)
    assert any(problem in found for found in _preview_problems(changed, "docs.html"))


def test_a_page_checked_under_another_name_has_the_wrong_url() -> None:
    assert _preview_problems(_page_text("docs.html"), "method.html") != []
    assert _page_url("index.html") == SITE_URL
    assert _page_url("docs.html") == SITE_URL + "docs.html"


def test_a_page_with_two_descriptions_is_reported() -> None:
    extra = '<meta name="description" content="Another." />\n    <title>'
    changed = _replace_once(_page_text("docs.html"), "<title>", extra)
    assert any("og:description is" in found for found in _preview_problems(changed, "docs.html"))


# --- The preview image -------------------------------------------------------------------------


def test_preview_image_is_a_png_of_the_stated_size() -> None:
    data = (WEBSITE / PREVIEW_IMAGE).read_bytes()
    assert _png_size(data) == PREVIEW_SIZE
    assert 1_000 < len(data) <= PREVIEW_MAX_BYTES


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "not a PNG"),
        (b"GIF89a" + b"\x00" * 30, "not a PNG"),
        (b"\x89PNG\r\n\x1a\n", "no header chunk"),
        (b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIDAT" + b"\x00" * 8, "no header chunk"),
        (b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 7, "no header chunk"),
    ],
)
def test_png_size_refuses_what_is_not_a_png(data: bytes, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _png_size(data)


def test_png_size_reads_width_then_height() -> None:
    header = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + struct.pack(">II", 7, 3)
    assert _png_size(header) == (7, 3)


# --- Icons -------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_names_the_icons(name: str) -> None:
    assert _icon_problems(_page_text(name)) == []


@pytest.mark.parametrize(("name", "size"), sorted(ICON_SIZES.items()))
def test_png_icon_has_the_stated_size(name: str, size: tuple[int, int]) -> None:
    assert _png_size((WEBSITE / name).read_bytes()) == size


_SVG_LINK = '<link rel="icon" href="favicon.svg" type="image/svg+xml" />'
_PNG_LINK = '<link rel="icon" href="favicon-32.png" type="image/png" sizes="32x32" />'
_TOUCH_LINK = '<link rel="apple-touch-icon" href="apple-touch-icon.png" />'


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        (_SVG_LINK, "", "icon links"),
        (_PNG_LINK, "", "icon links"),
        (_SVG_LINK, _SVG_LINK + _SVG_LINK, "icon links"),
        (_SVG_LINK, '<link rel="icon" href="/favicon.svg" type="image/svg+xml" />', "icon links"),
        (
            _SVG_LINK,
            '<link rel="icon" href="https://example.com/favicon.svg" type="image/svg+xml" />',
            "icon links",
        ),
        (_SVG_LINK, '<link rel="icon" href="favicon.svg" type="image/png" />', "icon links"),
        (_PNG_LINK, _PNG_LINK.replace("32x32", "16x16"), "icon links"),
        (_TOUCH_LINK, "", "touch icon links"),
        (_TOUCH_LINK, _TOUCH_LINK + _TOUCH_LINK, "touch icon links"),
        (_TOUCH_LINK, '<link rel="apple-touch-icon" href="favicon-32.png" />', "touch icon"),
    ],
)
def test_a_wrong_icon_link_is_reported(old: str, new: str, problem: str) -> None:
    changed = _replace_once(_page_text("docs.html"), old, new)
    assert any(problem in found for found in _icon_problems(changed))


def test_the_svg_icon_is_named_after_the_png_icon() -> None:
    text = _page_text("docs.html")
    swapped = text.replace(_PNG_LINK, "@").replace(_SVG_LINK, _PNG_LINK).replace("@", _SVG_LINK)
    assert swapped != text
    assert _icon_problems(swapped) != []


def test_svg_icon_can_run_and_load_nothing() -> None:
    text = (WEBSITE / SVG_ICON).read_text(encoding="utf-8")
    assert _svg_problems(text) == []
    root = ET.fromstring(text)
    assert root.attrib["viewBox"] == "0 0 32 32"
    assert root.find(f"{{{SVG_NAMESPACE}}}title") is not None


_SVG_OPEN = f'<svg xmlns="{SVG_NAMESPACE}" viewBox="0 0 32 32">'


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (f"{_SVG_OPEN}<script>alert(1)</script></svg>", "element script"),
        (f'{_SVG_OPEN}<rect onload="alert(1)" /></svg>', "attribute onload"),
        (f'{_SVG_OPEN}<image href="https://example.com/a.png" /></svg>', "element image"),
        (f'{_SVG_OPEN}<rect href="a.png" /></svg>', "attribute href"),
        (f"{_SVG_OPEN}<foreignObject /></svg>", "element foreignObject"),
        (f"{_SVG_OPEN}<style>rect{{fill:red}}</style></svg>", "element style"),
        (f'{_SVG_OPEN}<rect style="fill:red" /></svg>', "attribute style"),
        (f'{_SVG_OPEN}<rect fill="url(#a)" /></svg>', "value url(#a)"),
        (f'{_SVG_OPEN}<rect fill="javascript:alert(1)" /></svg>', "value javascript:alert(1)"),
        (f"{_SVG_OPEN}<a><rect /></a></svg>", "element a"),
        (f'{_SVG_OPEN}<use xmlns:x="http://www.w3.org/1999/xlink" x:href="#a" /></svg>', "use"),
        ('<svg viewBox="0 0 32 32"><rect /></svg>', "root is svg"),
        ('<html xmlns="http://www.w3.org/1999/xhtml" />', "root is"),
        (f'<!DOCTYPE svg [<!ENTITY a "b">]>{_SVG_OPEN}</svg>', "holds <!doctype"),
        (f'<?xml-stylesheet href="a.css"?>{_SVG_OPEN}</svg>', "holds <?xml-stylesheet"),
    ],
)
def test_an_svg_that_could_run_or_load_something_is_reported(text: str, problem: str) -> None:
    assert any(problem in found for found in _svg_problems(text))


def test_a_plain_svg_is_accepted() -> None:
    assert _svg_problems(f'{_SVG_OPEN}<title>T</title><rect x="1" fill="#fff" /></svg>') == []


# --- The site as published ---------------------------------------------------------------------


def test_preview_and_icon_files_are_inside_the_published_directory() -> None:
    for name in (PREVIEW_IMAGE, PNG_ICON, SVG_ICON, TOUCH_ICON):
        assert (WEBSITE / name).is_file(), name
    workflow = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "path: website" in workflow
