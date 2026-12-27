"""Tests for the structure every website page shares, and for what the pages show as fact."""

from __future__ import annotations

import html as html_text
import inspect
import json
import re
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

import pytest

from pipeline.sink_catalog import build_sink_catalog
from scanner.sink_scanner import scan_solidity_source
from scanner.web import WEB_WINDOW_SIZE
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    SETTLED_WITHOUT_SIGNER,
    MigrationDifficulty,
    SignerSupport,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
PAGE_NAMES = sorted(path.name for path in WEBSITE.glob("*.html"))
REPOSITORY = "https://github.com/skwaters/solidity-pqc-auditor"
NAV_PAGES = [
    "findings.html",
    "auditor.html",
    "survey.html",
    "comparison.html",
    "method.html",
    "docs.html",
]
FONT_FACE = re.compile(r"@font-face\s*\{([^{}]*)\}")

_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")


def _page(name: str) -> str:
    return (WEBSITE / name).read_text(encoding="utf-8")


def _css() -> str:
    return (WEBSITE / "styles.css").read_text(encoding="utf-8")


class _Tags(HTMLParser):
    """Every start tag of a page with its attributes, and every element id."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def _tags(text: str) -> list[tuple[str, dict[str, str | None]]]:
    parser = _Tags()
    parser.feed(text)
    return parser.tags


def _between(text: str, opening: str, closing: str) -> str:
    start = text.index(opening)
    return text[start : text.index(closing, start) + len(closing)]


def _top_level_rules(css: str) -> list[tuple[list[str], dict[str, str]]]:
    """Each rule outside a media query, as its selectors and its declarations."""
    depth = 0
    kept: list[str] = []
    for char in _COMMENT.sub("", css):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        kept.append(char if depth <= 1 else " ")
    rules: list[tuple[list[str], dict[str, str]]] = []
    for match in _RULE.finditer("".join(kept)):
        prelude = match.group(1).strip()
        if prelude.startswith("@"):
            continue
        declarations: dict[str, str] = {}
        for declaration in match.group(2).split(";"):
            name, colon, value = declaration.partition(":")
            if colon:
                declarations[name.strip()] = value.strip()
        rules.append(([part.strip() for part in prelude.split(",")], declarations))
    return rules


def _declarations(css: str, selector: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for selectors, declarations in _top_level_rules(css):
        if selector in selectors:
            found.update(declarations)
    return found


# --- The header and footer every page shares ---------------------------------------------------


def test_there_are_pages_to_check() -> None:
    assert set(PAGE_NAMES) == {"index.html", *NAV_PAGES}


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_has_the_shared_header(name: str) -> None:
    header = _between(_page(name), '<header class="site-header">', "</header>")
    tags = _tags(header)
    links = [attrs for tag, attrs in tags if tag == "a"]
    assert links[0] == {
        "class": "wordmark",
        "href": "index.html",
        **({"aria-current": "page"} if name == "index.html" else {}),
    }
    assert [attrs["href"] for attrs in links[1:7]] == NAV_PAGES
    action = links[7]
    assert action["class"] == "btn btn-accent"
    assert action["href"] == ("#scan" if name == "auditor.html" else "auditor.html")
    assert len(links) == 8
    # Exactly one link is marked as the page being read.
    current = [attrs["href"] for attrs in links if attrs.get("aria-current") == "page"]
    assert current == [name]
    buttons = [attrs for tag, attrs in tags if tag == "button"]
    assert buttons == [
        {
            "class": "btn btn-quiet nav-toggle",
            "type": "button",
            "aria-expanded": "false",
            "aria-controls": "site-nav",
        }
    ]
    assert ("nav", {"class": "nav", "id": "site-nav", "aria-label": "Primary"}) in tags


def test_every_page_has_the_same_footer() -> None:
    footers = {name: _between(_page(name), "<footer", "</footer>") for name in PAGE_NAMES}
    assert len(set(footers.values())) == 1
    footer = footers["index.html"]
    links = [attrs["href"] for tag, attrs in _tags(footer) if tag == "a"]
    assert links[:7] == ["index.html", *NAV_PAGES]
    assert links[7:] == [
        REPOSITORY,
        f"{REPOSITORY}/blob/main/README.md",
        f"{REPOSITORY}/blob/main/CHANGELOG.md",
        f"{REPOSITORY}/blob/main/LICENSE",
    ]
    for link in links[8:]:
        assert (REPO_ROOT / link.removeprefix(f"{REPOSITORY}/blob/main/")).is_file(), link
    assert "MIT" in (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Not a full security audit." in footer


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_has_one_main_heading_and_a_skip_link(name: str) -> None:
    text = _page(name)
    tags = _tags(text)
    assert [tag for tag, _attrs in tags].count("h1") == 1
    assert [tag for tag, _attrs in tags].count("main") == 1
    assert ("a", {"class": "skip", "href": "#content"}) in tags
    assert any(tag == "main" and attrs.get("id") == "content" for tag, attrs in tags)
    assert text.index('class="skip"') < text.index("<header")


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_every_link_inside_the_site_leads_somewhere(name: str) -> None:
    ids = {
        page: {attrs["id"] for _tag, attrs in _tags(_page(page)) if attrs.get("id")}
        for page in PAGE_NAMES
    }
    for tag, attrs in _tags(_page(name)):
        href = attrs.get("href")
        if tag != "a" or href is None or href.startswith("https://"):
            continue
        target, _hash, fragment = href.partition("#")
        page = target or name
        if page.startswith("data/") and not fragment:
            # A link to one of the site's own data files, for a reader without scripts.
            assert (WEBSITE / page).is_file(), href
            assert ".." not in page
            continue
        assert page in PAGE_NAMES, href
        if fragment:
            assert fragment in ids[page], href


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_element_ids_are_unique(name: str) -> None:
    ids = [attrs["id"] for _tag, attrs in _tags(_page(name)) if attrs.get("id")]
    assert len(ids) == len(set(ids))


# --- Fonts -------------------------------------------------------------------------------------


def _font_faces(css: str) -> dict[str, dict[str, str]]:
    """Each ``@font-face`` block of a stylesheet, by the family it declares."""
    faces: dict[str, dict[str, str]] = {}
    for body in FONT_FACE.findall(_COMMENT.sub("", css)):
        declarations: dict[str, str] = {}
        for declaration in body.split(";"):
            name, colon, value = declaration.partition(":")
            if colon:
                declarations[name.strip()] = " ".join(value.split())
        faces[declarations["font-family"].strip('"')] = declarations
    return faces


def _weights(value: str) -> range:
    """The weights a ``font-weight`` descriptor covers: one number, or a low and a high."""
    numbers = [int(part) for part in value.split()]
    if len(numbers) not in (1, 2) or numbers[0] > numbers[-1]:
        raise ValueError(f"not a font-weight descriptor: {value!r}")
    return range(numbers[0], numbers[-1] + 1)


def _font_file(face: dict[str, str]) -> str:
    match = re.fullmatch(r'url\("(fonts/[a-z0-9-]+\.woff2)"\) format\("woff2"\)', face["src"])
    assert match is not None, face["src"]
    return match.group(1)


def test_stylesheet_declares_both_families_from_the_site_own_files() -> None:
    faces = _font_faces(_css())
    assert set(faces) == {"Figtree", "JetBrains Mono"}
    assert len(FONT_FACE.findall(_css())) == 2
    for family, face in faces.items():
        data = (WEBSITE / _font_file(face)).read_bytes()
        assert data[:4] == b"wOF2", family
        assert 10_000 < len(data) < 100_000, family
        assert face["font-style"] == "normal"
        assert face["font-display"] == "swap"
        assert face["unicode-range"].startswith("U+0000-00FF")
    root = _declarations(_css(), ":root")
    assert root["--font-sans"].startswith('"Figtree",')
    assert root["--font-mono"].startswith('"JetBrains Mono",')


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_page_preloads_exactly_the_fonts_the_stylesheet_names(name: str) -> None:
    preloads = [attrs for tag, attrs in _tags(_page(name)) if attrs.get("rel") == "preload"]
    assert {attrs["href"] for attrs in preloads} == {
        _font_file(face) for face in _font_faces(_css()).values()
    }
    assert len(preloads) == 2
    for attrs in preloads:
        assert attrs["as"] == "font"
        assert attrs["type"] == "font/woff2"
        # Without this attribute a browser fetches the font twice.
        assert "crossorigin" in attrs


def test_every_page_has_the_same_head_links() -> None:
    links = {
        name: [attrs for tag, attrs in _tags(_page(name)) if tag == "link"] for name in PAGE_NAMES
    }
    assert all(found == links["index.html"] for found in links.values())
    assert [attrs["href"] for attrs in links["index.html"] if attrs.get("rel") == "stylesheet"] == [
        "styles.css"
    ]


def test_styles_use_only_weights_the_fonts_have() -> None:
    """Regression: headings asked for a weight the pages did not load, and looked thin."""
    css = _css()
    faces = _font_faces(css)
    sans = _weights(faces["Figtree"]["font-weight"])
    mono = _weights(faces["JetBrains Mono"]["font-weight"])
    checked = 0
    for selectors, declarations in _top_level_rules(css):
        weight = declarations.get("font-weight")
        if weight is None:
            continue
        assert int(weight) in sans or int(weight) in mono, selectors
        family = declarations.get("font-family", "")
        if "var(--font-mono)" in family:
            assert int(weight) in mono, selectors
            checked += 1
        if "var(--font-sans)" in family:
            assert int(weight) in sans, selectors
            checked += 1
    assert checked >= 5
    assert _declarations(css, "h1")["font-weight"] == "900"
    assert 900 in sans
    assert 900 not in mono
    assert _declarations(css, "body")["font-weight"] == "400"
    assert 400 in sans


@pytest.mark.parametrize(
    ("value", "low", "high"),
    [("300 900", 300, 900), ("100 800", 100, 800), ("400", 400, 400), (" 400  700 ", 400, 700)],
)
def test_weight_descriptor_is_read_as_a_range(value: str, low: int, high: int) -> None:
    weights = _weights(value)
    assert (weights[0], weights[-1]) == (low, high)
    assert low - 1 not in weights
    assert high + 1 not in weights


@pytest.mark.parametrize("value", ["", "900 300", "100 400 900", "bold", "normal"])
def test_weight_descriptor_that_is_not_a_range_is_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        _weights(value)


def test_font_faces_are_read_from_a_stylesheet() -> None:
    css = (
        '/* note */ @font-face { font-family: "A B"; font-weight: 100 800;\n'
        '  src: url("fonts/a.woff2") format("woff2"); }\n'
        "@font-face { font-family: C; font-weight: 400; }\nbody { font-weight: 400; }"
    )
    faces = _font_faces(css)
    assert set(faces) == {"A B", "C"}
    assert faces["A B"]["font-weight"] == "100 800"
    assert _font_file(faces["A B"]) == "fonts/a.woff2"
    assert _font_faces("body { color: red; }") == {}


@pytest.mark.parametrize(
    "source",
    [
        'url("https://fonts.gstatic.com/s/a.woff2") format("woff2")',
        'url("//example.org/fonts/a.woff2") format("woff2")',
        'url("../fonts/a.woff2") format("woff2")',
        'url("fonts/a.ttf") format("truetype")',
        'url(fonts/a.woff2) format("woff2")',
        'local("Figtree"), url("fonts/a.woff2") format("woff2")',
    ],
)
def test_font_source_outside_the_site_fonts_directory_is_refused(source: str) -> None:
    with pytest.raises(AssertionError):
        _font_file({"src": source})


# --- Layout rules that were broken once --------------------------------------------------------


def test_menu_button_is_hidden_until_the_screen_is_narrow() -> None:
    """Regression: the button rule came later than the rule hiding the menu button."""
    css = _css()
    assert _declarations(css, ".nav-toggle.btn") == {"display": "none"}
    narrow = css[css.index("@media (max-width: 900px)") :]
    assert re.search(r"\.nav-toggle\.btn \{\s*display: inline-flex;", narrow)
    order = [selectors for selectors, _declarations_ in _top_level_rules(css)]
    assert order.index([".nav-toggle.btn"]) > order.index([".btn"])


def test_accent_action_in_the_menu_keeps_its_dark_text() -> None:
    """Regression: the menu's link colour won over the accent button's text colour."""
    css = _css()
    assert _declarations(css, ".nav a.btn-accent")["color"] == "var(--on-accent)"
    assert _declarations(css, ".btn-accent")["color"] == "var(--on-accent)"


def test_open_finding_does_not_widen_its_table() -> None:
    rule = _declarations(_css(), ".detail-row .detail")
    assert rule["width"] == "0"
    assert rule["min-width"] == "100%"


def test_open_finding_is_as_wide_as_what_is_in_view_of_its_table() -> None:
    """Regression for #216: on a phone the detail was as wide as the table, about 860 px.

    The table scrolls sideways there, so most of each line of the detail was out of view.
    """
    css = _css()
    assert _declarations(css, ".index-panel .table-wrap") == {"container-type": "inline-size"}
    assert _declarations(css, ".table-wrap") == {"overflow-x": "auto"}
    start = css.index("@supports (width: 1cqw) {")
    block = css[start : css.index("\n}\n", start)]
    assert re.findall(r"^  (\S.*) \{$", block, flags=re.MULTILINE) == [".detail-row .detail"]
    assert re.findall(r"^    ([a-z-]+): ([^;]+);$", block, flags=re.MULTILINE) == [
        ("position", "sticky"),
        ("left", "0"),
        ("width", "100cqw"),
        ("min-width", "0"),
    ]
    # Without container units the earlier rule stands, and it comes first.
    assert css.index(".detail-row .detail {\n  width: 0;") < start
    assert css.count("cqw") == 3
    # The wrap that is measured is the one the findings table is in.
    page = _page("findings.html")
    panel = _between(page, 'aria-labelledby="index-title"', "</section>")
    assert '<section class="panel index-panel" aria-labelledby="index-title">' in page
    assert panel.count('<div class="table-wrap">') == 1
    assert panel.index('<div class="table-wrap">') < panel.index('<tbody id="index-rows">')
    # Nothing but a stylesheet rule does this, so the page's policy needs no change.
    assert "cqw" not in (WEBSITE / "index.js").read_text(encoding="utf-8")


def test_motion_is_switched_off_on_request() -> None:
    css = _css()
    reduced = css[css.index("@media (prefers-reduced-motion: reduce)") :]
    assert "animation: none;" in reduced
    assert "transition: none;" in reduced
    animated = [
        selectors
        for selectors, declarations in _top_level_rules(css)
        if "animation" in declarations
    ]
    assert animated == [[".hero-enter"]]
    assert ".hero-enter" in reduced


def test_top_level_rules_skip_comments_and_media_queries() -> None:
    css = "/* a { color: red; } */ b, i { color: blue; } @media (x) { u { color: green; } }"
    assert _top_level_rules(css) == [(["b", "i"], {"color": "blue"})]
    assert _declarations(css, "i") == {"color": "blue"}
    assert _declarations(css, "u") == {}


# --- The sample finding on the homepage --------------------------------------------------------

CARD_FILE = "ECDSA.sol"
CARD_CORPUS = "openzeppelin-ecdsa"
_CARD_LINE = re.compile(
    r'<span class="ctx-line"( data-hit="true")?><span class="ctx-no">(\d+)</span>'
    r'<span class="ctx-code">(.*?)</span></span>(?=<span class="ctx-line"|</code>)'
)


def _card() -> str:
    return _between(_page("index.html"), '<figure class="cite"', "</figure>")


def _card_lines() -> list[tuple[bool, int, str]]:
    lines = []
    for hit, number, code in _CARD_LINE.findall(_card()):
        plain = html_text.unescape(re.sub(r"</?span[^>]*>", "", code))
        lines.append((bool(hit), int(number), plain))
    return lines


def _stored_card_finding() -> dict[str, object]:
    index = json.loads((WEBSITE / "data" / "findings_index.json").read_text(encoding="utf-8"))
    entry = next(item for item in index["entries"] if item["corpus_id"] == CARD_CORPUS)
    (finding,) = entry["findings"]
    assert finding["file_path"] == CARD_FILE
    return dict(finding)


def test_homepage_sample_quotes_the_source_line_for_line() -> None:
    source = (WEBSITE / "samples" / CARD_FILE).read_text(encoding="utf-8").splitlines()
    lines = _card_lines()
    assert len(lines) >= 3
    numbers = [number for _hit, number, _code in lines]
    assert numbers == list(range(numbers[0], numbers[0] + len(numbers)))
    for _hit, number, code in lines:
        assert code == source[number - 1], number


def test_homepage_sample_marks_the_line_the_scanner_cites() -> None:
    finding = _stored_card_finding()
    cited = [number for hit, number, _code in _card_lines() if hit]
    assert cited == [finding["line_number"]]
    card = _card()
    assert f"<span>{CARD_FILE}</span>" in card
    assert f"<span>line {finding['line_number']}</span>" in card
    pattern = str(finding["matched_pattern"])
    assert card.count(f'<span class="hit">{pattern}</span>') == 1
    found = scan_solidity_source((WEBSITE / "samples" / CARD_FILE).read_text(encoding="utf-8"))
    assert [(item["line_number"], item["matched_pattern"]) for item in found] == [
        (finding["line_number"], pattern)
    ]


def _script_labels(name: str) -> dict[str, str]:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    body = _between(script, f"const {name} = {{", "};")
    return dict(re.findall(r"^\s+([A-Z0-9_]+): \"([^\"]+)\",$", body, flags=re.MULTILINE))


def _card_field(element_id: str) -> str:
    match = re.search(rf'<dd id="{element_id}">([^<]*)</dd>', _card())
    assert match is not None, element_id
    return match.group(1)


def test_homepage_sample_shows_the_stored_kind_and_classification() -> None:
    finding = _stored_card_finding()
    titles = {entry.kind.value: entry.title for entry in build_sink_catalog().kinds()}
    assert _card_field("card-kind") == titles[str(finding["primitive_type"])]
    stored = json.loads((WEBSITE / "data" / "classified_findings.json").read_text(encoding="utf-8"))
    (answer,) = [
        item for item in stored["classifications"] if item["finding_id"] == finding["finding_id"]
    ]
    assert _card_field("card-usage") == _script_labels("USAGE_LABELS")[answer["usage_category"]]
    shown = _difficulty_text(answer, str(finding["primitive_type"]))
    assert _card_field("card-difficulty") == shown
    # The sample is a library line with no caller in its file, which the scanner settles.
    assert answer["difficulty_by"] == "SCANNER"
    assert _card_field("card-difficulty") == "Depends on callers"


def _script_constant(name: str) -> str:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    match = re.search(rf'^const {name} = "([^"]+)";$', script, flags=re.MULTILINE)
    assert match is not None, name
    return match.group(1)


def _difficulty_text(answer: dict[str, object], primitive_type: str) -> str:
    """What the script's ``difficultyText`` shows for a stored classification."""
    label = _script_labels("DIFFICULTY_LABELS")[str(answer["migration_difficulty"])]
    if answer["difficulty_by"] != "SCANNER":
        return label + _script_constant("MODEL_ESTIMATE_SUFFIX")
    if answer["migration_difficulty"] != "UNKNOWN":
        return label
    if primitive_type == _script_constant("DEPENDS_ON_USE_KIND"):
        return _script_constant("DEPENDS_ON_USE_LABEL")
    return _script_constant("SETTLED_UNKNOWN_LABEL")


def test_script_shows_a_difficulty_by_who_decided_it() -> None:
    """The Python reading above is the script's own rule, line for line."""
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    body = _between(script, "function difficultyText(answer, finding) {", "\n}\n")
    assert [line.strip() for line in body.strip().splitlines()] == [
        "function difficultyText(answer, finding) {",
        'if (!answer) return "";',
        "const label = labelFor(DIFFICULTY_LABELS, answer.migration_difficulty);",
        'if (!settledByScanner(answer)) return label ? label + MODEL_ESTIMATE_SUFFIX : "";',
        'if (answer.migration_difficulty !== "UNKNOWN") return label;',
        "const onTheUse = Boolean(finding) && finding.primitive_type === DEPENDS_ON_USE_KIND;",
        "return onTheUse ? DEPENDS_ON_USE_LABEL : SETTLED_UNKNOWN_LABEL;",
        "}",
    ]
    settled = _between(script, "function settledByScanner(answer) {", "\n}\n")
    assert 'return Boolean(answer) && answer.difficulty_by === "SCANNER";' in settled
    assert _script_constant("MODEL_ESTIMATE_SUFFIX") == " (model's estimate)"
    assert _script_constant("SETTLED_UNKNOWN_LABEL") == "Depends on callers"
    assert _script_constant("DEPENDS_ON_USE_LABEL") == "Depends on the use"
    # The one kind whose settled difficulty is not known is the one the script names, and
    # a line of that kind is never a library line whose callers are elsewhere.
    unknown_kinds = [
        kind.value
        for kind, difficulty in SETTLED_WITHOUT_SIGNER.items()
        if difficulty is MigrationDifficulty.UNKNOWN
    ]
    assert unknown_kinds == [_script_constant("DEPENDS_ON_USE_KIND")] == ["MODEXP_PRECOMPILE"]
    stored = json.loads((WEBSITE / "data" / "classified_findings.json").read_text(encoding="utf-8"))
    kinds = {
        finding["finding_id"]: finding["primitive_type"]
        for entry in _index()["entries"]  # type: ignore[union-attr]
        for finding in entry["findings"]
    }
    shown = Counter(
        _difficulty_text(item, kinds[item["finding_id"]]) for item in stored["classifications"]
    )
    # No published difficulty is a model's estimate now, so none is marked as one.
    assert shown == {
        "High": 17,
        "Medium": 10,
        "Depends on callers": 8,
        "Low": 7,
        "Depends on the use": 3,
    }
    callers = SETTLED_DIFFICULTY_REASONS[SignerSupport.CALLERS_UNKNOWN]
    for item in stored["classifications"]:
        on_the_use = kinds[item["finding_id"]] == "MODEXP_PRECOMPILE"
        if item["migration_difficulty"] == "UNKNOWN":
            assert (item["difficulty_reason"] == callers) is not on_the_use
        if on_the_use:
            assert item["migration_difficulty"] == "UNKNOWN"


def test_pages_describe_the_rule_the_code_applies() -> None:
    home = (WEBSITE / "index.html").read_text(encoding="utf-8")
    method = (WEBSITE / "method.html").read_text(encoding="utf-8")
    assert (
        "In full mode, a constrained model labels usage. Migration difficulty comes from the "
        "scanner where it can settle it." in home
    )
    assert (
        "low where a contract signer is accepted, high where only a key holder can sign, the "
        "signature is passed on as v, r, s, or a contract signer is handed a signature of fixed "
        "length, and dependent on the callers where no function in the file reaches the line"
        in method
    )
    assert (
        "Where a line checks no account's signature, the kind of line decides it: medium for "
        "P-256 or RSA verification, where the check has to be replaced and no account has to "
        "move, high for a pairing precompile and for ecrecover used to multiply a point, where "
        "something outside the code changes too, and dependent on the use for modular "
        "exponentiation." in method
    )
    by_kind: dict[str, set[str]] = {}
    for kind, difficulty in SETTLED_WITHOUT_SIGNER.items():
        by_kind.setdefault(difficulty.value, set()).add(kind.value)
    assert by_kind == {
        "MEDIUM": {"P256", "RSA"},
        "HIGH": {"BN254_PRECOMPILE", "BLS12_PRECOMPILE", "ECRECOVER"},
        "UNKNOWN": {"MODEXP_PRECOMPILE"},
    }
    assert "Anywhere else the difficulty is the model's estimate." in method
    assert "labels its usage and its migration difficulty" not in method
    by_value: dict[str, set[str]] = {}
    for support, difficulty in SETTLED_DIFFICULTY.items():
        by_value.setdefault(difficulty.value, set()).add(support.value)
    assert by_value == {
        "LOW": {"KEY_OR_CONTRACT", "CONTRACT_ONLY"},
        "HIGH": {"KEY_ONLY", "CALLEE_DECIDES", "CONTRACT_FIXED_LENGTH"},
        "UNKNOWN": {"CALLERS_UNKNOWN"},
    }


# --- The graphic of the stored scan ------------------------------------------------------------


def _index() -> dict[str, object]:
    loaded = json.loads((WEBSITE / "data" / "findings_index.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_graphic_groups_every_source_under_a_package_row() -> None:
    """The page groups sources by repository. Each group must match its package row."""
    index = json.loads((WEBSITE / "data" / "findings_index.json").read_text(encoding="utf-8"))
    by_repository: dict[str, list[dict[str, object]]] = {}
    for entry in index["entries"]:
        upstream = entry.get("upstream")
        key = upstream["repository"] if upstream else ""
        by_repository.setdefault(key, []).append(entry)
    rows = index["packages"]["packages"]
    keys = [row["repository"] or "" for row in rows]
    assert len(keys) == len(set(keys))
    assert set(keys) == set(by_repository)
    for row in rows:
        sources = by_repository[row["repository"] or ""]
        assert len(sources) == row["source_count"], row["package"]
        assert sum(len(entry["findings"]) for entry in sources) == row["finding_count"]
        without = sum(1 for entry in sources if not entry["findings"])
        assert without == row["sources_without_named_sinks"]
    assert sum(row["source_count"] for row in rows) == len(index["entries"])
    assert sum(row["finding_count"] for row in rows) == index["summary"]["finding_count"]


def test_graphic_script_draws_from_the_index_and_writes_text_only() -> None:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    body = script[script.index("const MAX_MARKS_PER_SOURCE") : script.index("async function boot")]
    assert "entry.upstream ? entry.upstream.repository : null" in body
    assert "repositoryKey(row.repository)" in body
    assert "map.replaceChildren(...groups);" in body
    assert 'columns.setAttribute("aria-hidden", "true");' in body
    # No source is left out when its package has no row.
    assert "for (const sources of byRepository.values())" in body
    # A finding count is drawn as that many marks, up to a bound.
    assert "Math.min(count, MAX_MARKS_PER_SOURCE)" in body
    assert 'count === 0) column.append(corpusMark("mark mark-none"))' in body
    limit = re.search(r"const MAX_MARKS_PER_SOURCE = (\d+);", body)
    assert limit is not None
    most = max(len(entry["findings"]) for entry in _index()["entries"])  # type: ignore[union-attr]
    assert most <= int(limit.group(1))
    assert ".href" not in body
    assert "externalLink" not in body


def test_homepage_names_the_graphic_for_readers_who_cannot_see_it() -> None:
    page = _page("index.html")
    assert (
        '<ol class="corpus-map" id="corpus-map" aria-label="Stored findings in each package">'
        in page
    )
    assert '<p id="scene-summary">' in page
    assert '<ul class="corpus-key" aria-hidden="true">' in page


# --- Numbered source context -------------------------------------------------------------------


def _context_lines(script: str) -> int:
    match = re.search(r"^const CONTEXT_LINES = (\d+);$", script, flags=re.MULTILINE)
    assert match is not None
    return int(match.group(1))


def test_page_numbers_context_with_the_window_the_scanner_cuts() -> None:
    script = (WEBSITE / "site.js").read_text(encoding="utf-8")
    assert _context_lines(script) == WEB_WINDOW_SIZE
    default = inspect.signature(scan_solidity_source).parameters["window_size"].default
    assert _context_lines(script) == default


def _cited_position(context: str, line_number: int, window: int) -> tuple[list[str], int]:
    """Where the page expects the cited line, by the rule in site.js."""
    lines = re.split(r"\r\n|\n|\r", context)
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()
    return lines, min(line_number - 1, window)


def _stored_findings() -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for entry in _index()["entries"]:  # type: ignore[union-attr]
        found.extend(entry["findings"])
    samples = json.loads((WEBSITE / "data" / "sample_scans.json").read_text(encoding="utf-8"))
    for report in samples.values():
        found.extend(report["findings"])
    return found


def test_every_stored_finding_has_its_cited_line_where_the_page_numbers_it() -> None:
    findings = _stored_findings()
    assert len(findings) > 40
    for finding in findings:
        lines, position = _cited_position(
            str(finding["context_window"]), int(str(finding["line_number"])), WEB_WINDOW_SIZE
        )
        assert position < len(lines), finding["file_path"]
        assert lines[position] == finding["sink_line"], finding["file_path"]


@pytest.mark.parametrize("line_number", [1, 2, 15, 16, 17, 40, 59, 60])
def test_cited_line_is_found_at_the_start_middle_and_end_of_a_file(line_number: int) -> None:
    body = [f"uint256 constant A{row} = {row};" for row in range(1, 61)]
    body[line_number - 1] = "address signer = ecrecover(hash, v, r, s);"
    (finding,) = scan_solidity_source("\n".join(body) + "\n")
    assert finding["line_number"] == line_number
    lines, position = _cited_position(str(finding["context_window"]), line_number, WEB_WINDOW_SIZE)
    assert lines[position] == finding["sink_line"]
    assert line_number - position >= 1


def test_context_script_falls_back_to_plain_text_and_writes_no_markup() -> None:
    script = (WEBSITE / "site.js").read_text(encoding="utf-8")
    body = script[script.index("function showContext(") :]
    check = body.index("lines[before] === String(sinkLine)")
    fallback = body.index("target.textContent = text;")
    build = body.index('document.createElement("code")')
    assert check < fallback < build
    assert "Math.min(cited - 1, CONTEXT_LINES)" in body
    assert "number.textContent = String(cited - before + position);" in body
    assert "code.textContent = content;" in body
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert sink not in script


@pytest.mark.parametrize(
    ("name", "script", "call"),
    [
        ("auditor.html", "auditor.js", 'document.querySelector("#d-context")'),
        ("findings.html", "index.js", 'document.querySelector("#i-context")'),
    ],
)
def test_pages_show_context_through_the_shared_function(name: str, script: str, call: str) -> None:
    sources = [attrs["src"] for tag, attrs in _tags(_page(name)) if tag == "script"]
    assert sources == ["site.js", script]
    text = (WEBSITE / script).read_text(encoding="utf-8")
    use = text[text.index("showContext(") :]
    assert use.index(call) < use.index("finding.context_window")
    assert use.index("finding.context_window") < use.index("finding.line_number")
    assert use.index("finding.line_number") < use.index("finding.sink_line")
    assert "function showContext(" not in text


def test_auditor_keeps_the_cited_line_the_scanner_returns() -> None:
    script = (WEBSITE / "auditor.js").read_text(encoding="utf-8")
    assert "sink_line: String(item.sink_line)," in script


# --- A finding's detail on the Findings page ---------------------------------------------------


def test_finding_detail_opens_under_its_row_and_closes_again() -> None:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    show = _between(script, "function showFinding(tr, entry, finding, answer) {", "\n}\n")
    assert show.index("if (openRow === tr) {") < show.index("closeFinding();")
    assert "tr.after(holder);" in show
    assert 'tr.setAttribute("aria-expanded", "true");' in show
    close = _between(script, "function closeFinding() {", "\n}\n")
    assert 'openRow.setAttribute("aria-expanded", "false");' in close
    assert "holder.hidden = true;" in close
    row = _between(script, "function findingRow(", "\n}\n")
    assert 'tr.setAttribute("aria-expanded", "false");' in row
    assert 'event.key === "Escape" && openRow === tr' in row
    # A click on the line link opens the link and leaves the row alone.
    assert 'event.target.closest("a")) return;' in row
    holder = _between(script, "function detailHolder(", "\n}\n")
    assert "cell.colSpan = columns;" in holder
    assert "cell.append(detail);" in holder


def test_findings_page_says_how_to_close_a_finding() -> None:
    assert "select it again to close it" in " ".join(_page("findings.html").split())


# --- What the Method and Docs pages state ------------------------------------------------------


def test_method_page_repeats_the_readme_on_untrusted_input() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    page = " ".join(_page("method.html").split())
    for claim in (
        "The scanner is written to be safe to run on text from a stranger.",
        "It never executes or compiles what it reads",
        "its running time grows in proportion to the size of the input",
    ):
        assert claim in readme
        assert claim in page
    assert f"{_context_word(WEB_WINDOW_SIZE)} lines of context on either side" in page
    assert 'href="index.html#benchmarks"' in page


def _context_word(count: int) -> str:
    return {15: "fifteen"}[count]


def test_docs_page_commands_are_the_readme_commands() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    commands = [
        html_text.unescape(line)
        for block in re.findall(r"<pre><code>(.*?)</code></pre>", _page("docs.html"), re.DOTALL)
        for line in block.splitlines()
    ]
    assert len(commands) >= 12
    for command in commands:
        if command == "python -m http.server 8765 --directory website":
            continue
        assert command in readme, command
    assert "LLM_API_KEY" in _page("docs.html")
    assert "requires `LLM_API_KEY`" in readme
