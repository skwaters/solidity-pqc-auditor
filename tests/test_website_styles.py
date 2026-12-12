"""Tests for style rules the website's layout depends on."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
STYLES = WEBSITE / "styles.css"

_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")


def _declarations(css: str, selector: str) -> dict[str, str]:
    """Every declaration that applies to ``selector`` outside a media query, last one winning."""
    found: dict[str, str] = {}
    depth = 0
    top_level: list[str] = []
    for char in _COMMENT.sub("", css):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        top_level.append(char if depth <= 1 else " ")
    text = "".join(top_level)
    for match in _RULE.finditer(text):
        prelude = match.group(1).strip()
        if prelude.startswith("@"):
            continue
        selectors = [part.strip() for part in prelude.split(",")]
        if selector not in selectors:
            continue
        for declaration in match.group(2).split(";"):
            name, colon, value = declaration.partition(":")
            if colon:
                found[name.strip()] = value.strip()
    return found


def _context_block_problems(css: str) -> list[str]:
    """What is wrong with the rule for the source context shown in a finding's detail."""
    rule = _declarations(css, ".detail pre")
    if not rule:
        return ["no rule for .detail pre"]
    problems: list[str] = []
    if rule.get("overflow-x") != "auto" and rule.get("overflow") != "auto":
        problems.append("the block does not scroll sideways")
    if rule.get("max-width") != "100%":
        problems.append("the block may be wider than its panel")
    if "var(--font-mono)" not in rule.get("font-family", ""):
        problems.append("the block is not set in the code font")
    size = re.fullmatch(r"([0-9.]+)rem", rule.get("font-size", ""))
    if size is None or not 0.7 <= float(size.group(1)) <= 0.9:
        problems.append("the block is not set at the size of other code")
    return problems


def test_source_context_block_stays_inside_its_panel() -> None:
    assert _context_block_problems(STYLES.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("page", ["auditor.html", "findings.html"])
def test_pages_show_source_context_in_the_styled_block(page: str) -> None:
    html = (WEBSITE / page).read_text(encoding="utf-8")
    detail = re.search(r'<div class="detail"[^>]*>(.*?)</div>', html, re.DOTALL)
    assert detail is not None
    assert re.search(r'<pre id="[a-z]-context"></pre>', detail.group(1))


_GOOD = """
.detail pre {
  max-width: 100%;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.78rem;
}
"""


def test_checker_accepts_a_good_rule() -> None:
    assert _context_block_problems(_GOOD) == []


@pytest.mark.parametrize(
    ("css", "problem"),
    [
        ("", "no rule for .detail pre"),
        (".detail dl { overflow-x: auto; }", "no rule for .detail pre"),
        ("/* .detail pre { overflow-x: auto; } */", "no rule for .detail pre"),
        (
            "@media (max-width: 900px) {" + _GOOD + "}",
            "no rule for .detail pre",
        ),
        (_GOOD.replace("overflow-x: auto;", ""), "the block does not scroll sideways"),
        (_GOOD.replace("overflow-x: auto", "overflow-x: visible"), "the block does not scroll"),
        (_GOOD + ".detail pre { overflow-x: visible; }", "the block does not scroll sideways"),
        (_GOOD.replace("max-width: 100%;", ""), "the block may be wider than its panel"),
        (_GOOD.replace("max-width: 100%", "max-width: none"), "the block may be wider"),
        (_GOOD.replace("var(--font-mono)", "var(--font-sans)"), "not set in the code font"),
        (_GOOD.replace("font-size: 0.78rem;", ""), "not set at the size of other code"),
        (_GOOD.replace("0.78rem", "1.4rem"), "not set at the size of other code"),
        (_GOOD.replace("0.78rem", "13px"), "not set at the size of other code"),
    ],
)
def test_checker_reports_a_faulty_rule(css: str, problem: str) -> None:
    assert any(problem in found for found in _context_block_problems(css))


def test_checker_reads_a_rule_that_shares_its_selector_list() -> None:
    css = ".docs-block pre, .detail pre {" + _GOOD.split("{", 1)[1]
    assert _context_block_problems(css) == []
