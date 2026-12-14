"""Tests for the sink-kind catalogue and its published copies."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from llm.classifier import map_matched_pattern_to_primitive
from pipeline import sink_catalog
from pipeline.sink_catalog import (
    DEFAULT_OUTPUT,
    README_BLOCK_END,
    README_BLOCK_START,
    SinkCatalog,
    SinkCatalogError,
    SinkGroup,
    SinkGroupEntry,
    SinkKindEntry,
    build_sink_catalog,
    load_sink_catalog,
    main,
    patterns_by_kind,
    render_readme_block,
    render_sink_catalog,
    replace_readme_block,
    update_readme,
    write_sink_catalog,
)
from scanner.assembly_selector_calls import find_assembly_selector_calls
from scanner.indirect_calls import indirect_patterns
from scanner.library_calls import LIBRARY_RULES, library_patterns
from scanner.precompile_calls import TRACKED_PRECOMPILES, precompile_patterns
from scanner.signature_functions import SIGNATURE_FUNCTIONS
from scanner.sink_scanner import (
    ECRECOVER_LABEL,
    P256_IMPLEMENTATION_LABELS,
    prepare_source_for_scan,
    scan_solidity_file,
    scanner_patterns,
)
from schemas.audit_schema import PrimitiveType

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
README = REPO_ROOT / "README.md"
REGENERATE = "run: python -m pipeline.sink_catalog"
SCANNED_TREES = (
    REPO_ROOT / "evals" / "golden_dataset",
    REPO_ROOT / "evals" / "heldout_dataset" / "sources",
    REPO_ROOT / "corpus" / "sources",
    WEBSITE / "samples",
)


def _kind(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "kind": "ECDSA",
        "title": "ECDSA library",
        "summary": "A recover call.",
        "patterns": ["ECDSA."],
    }
    payload.update(overrides)
    return payload


def _catalog_payload() -> dict[str, Any]:
    return json.loads(render_sink_catalog(build_sink_catalog()))


def _section(html: str) -> str:
    start = html.index('id="sink-kinds-section"')
    return html[start : html.index("</section>", start)]


# --- Scanner label list ------------------------------------------------------------


def test_scanner_patterns_join_every_rule_table() -> None:
    patterns = scanner_patterns()
    assert patterns == (
        ECRECOVER_LABEL,
        *library_patterns(),
        *indirect_patterns(),
        *P256_IMPLEMENTATION_LABELS,
        *precompile_patterns(),
    )
    assert len(set(patterns)) == len(patterns)
    assert all(pattern and pattern == pattern.strip() for pattern in patterns)


def test_scanner_patterns_cover_each_rule_table() -> None:
    patterns = set(scanner_patterns())
    assert {rule.pattern for rule in LIBRARY_RULES} <= patterns
    assert {function.pattern for function in SIGNATURE_FUNCTIONS} <= patterns
    assert len(precompile_patterns()) == len(TRACKED_PRECOMPILES)
    assert {int(pattern, 16) for pattern in precompile_patterns()} == set(TRACKED_PRECOMPILES)


def test_precompile_patterns_are_canonical_and_ordered() -> None:
    patterns = precompile_patterns()
    assert patterns[0] == "0x01"
    assert patterns[-1] == "0x100"
    assert [int(pattern, 16) for pattern in patterns] == sorted(TRACKED_PRECOMPILES)
    assert all(pattern == pattern.lower() for pattern in patterns)


def test_assembly_selector_calls_reuse_the_indirect_labels() -> None:
    for function in SIGNATURE_FUNCTIONS:
        source = (
            "contract A { function f(address t) external { assembly {\n"
            f"    mstore(0x00, shl(224, {function.selector:#010x}))\n"
            "    pop(staticcall(gas(), t, 0x00, 0x64, 0x00, 0x20))\n"
            "} } }\n"
        )
        found = find_assembly_selector_calls(prepare_source_for_scan(source))
        assert [pattern for _, pattern in found] == [function.pattern], function.signature
        assert function.pattern in indirect_patterns()


def test_every_label_reported_on_stored_sources_is_in_the_scanner_list() -> None:
    known = set(scanner_patterns())
    files = [path for tree in SCANNED_TREES for path in sorted(tree.rglob("*.sol"))]
    assert len(files) > 50
    reported: set[str] = set()
    for path in files:
        reported |= {str(sink["matched_pattern"]) for sink in scan_solidity_file(str(path))}
    assert reported, "no findings on the stored sources"
    assert reported <= known, sorted(reported - known)


def test_every_scanner_label_maps_to_a_kind() -> None:
    for pattern in scanner_patterns():
        assert isinstance(map_matched_pattern_to_primitive(pattern), PrimitiveType), pattern


# --- Schema ------------------------------------------------------------------------


def test_kind_entry_accepts_a_valid_payload() -> None:
    entry = SinkKindEntry.model_validate(_kind())
    assert entry.kind is PrimitiveType.ECDSA
    assert entry.patterns == ["ECDSA."]


@pytest.mark.parametrize(
    "overrides",
    [
        {"kind": "ecdsa"},
        {"kind": "ED25519"},
        {"kind": ""},
        {"kind": None},
        {"kind": 3},
        {"title": ""},
        {"title": None},
        {"title": 7},
        {"summary": ""},
        {"summary": None},
        {"patterns": []},
        {"patterns": None},
        {"patterns": "ECDSA."},
        {"patterns": [""]},
        {"patterns": ["   "]},
        {"patterns": [3]},
        {"patterns": ["ECDSA.", "ECDSA."]},
    ],
)
def test_kind_entry_rejects_invalid_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        SinkKindEntry.model_validate(_kind(**overrides))


@pytest.mark.parametrize("field_name", ["kind", "title", "summary", "patterns"])
def test_kind_entry_requires_every_field(field_name: str) -> None:
    payload = _kind()
    del payload[field_name]
    with pytest.raises(ValidationError):
        SinkKindEntry.model_validate(payload)


def test_kind_entry_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        SinkKindEntry.model_validate(_kind(severity="HIGH"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"group": "signature"},
        {"group": "OTHER"},
        {"group": None},
        {"title": ""},
        {"title": None},
        {"kinds": []},
        {"kinds": None},
        {"kinds": [{"kind": "ECDSA"}]},
    ],
)
def test_group_entry_rejects_invalid_values(overrides: dict[str, Any]) -> None:
    payload: dict[str, Any] = {"group": "SIGNATURE", "title": "Signatures", "kinds": [_kind()]}
    payload.update(overrides)
    with pytest.raises(ValidationError):
        SinkGroupEntry.model_validate(payload)


@pytest.mark.parametrize("field_name", ["group", "title", "kinds"])
def test_group_entry_requires_every_field(field_name: str) -> None:
    payload: dict[str, Any] = {"group": "SIGNATURE", "title": "Signatures", "kinds": [_kind()]}
    del payload[field_name]
    with pytest.raises(ValidationError):
        SinkGroupEntry.model_validate(payload)


def test_group_entry_rejects_unknown_fields() -> None:
    payload = {"group": "SIGNATURE", "title": "Signatures", "kinds": [_kind()], "note": "x"}
    with pytest.raises(ValidationError):
        SinkGroupEntry.model_validate(payload)


def test_catalog_round_trips_through_json() -> None:
    catalog = build_sink_catalog()
    restored = SinkCatalog.model_validate_json(catalog.model_dump_json())
    assert restored == catalog
    assert render_sink_catalog(restored) == render_sink_catalog(catalog)


def test_catalog_rejects_unknown_fields() -> None:
    payload = _catalog_payload()
    payload["generated_at"] = "2026-01-01"
    with pytest.raises(ValidationError):
        SinkCatalog.model_validate(payload)


@pytest.mark.parametrize("groups", [[], None, "SIGNATURE"])
def test_catalog_requires_groups(groups: Any) -> None:
    with pytest.raises(ValidationError):
        SinkCatalog.model_validate({"groups": groups})
    with pytest.raises(ValidationError):
        SinkCatalog.model_validate({})


def test_catalog_rejects_a_missing_kind() -> None:
    payload = _catalog_payload()
    dropped = payload["groups"][0]["kinds"].pop()
    with pytest.raises(ValidationError, match=f"without an entry: {dropped['kind']}"):
        SinkCatalog.model_validate(payload)


def test_catalog_rejects_a_kind_listed_twice() -> None:
    payload = _catalog_payload()
    copy = dict(payload["groups"][0]["kinds"][0], patterns=["another"])
    payload["groups"][1]["kinds"].append(copy)
    with pytest.raises(ValidationError, match="sink kind is listed twice"):
        SinkCatalog.model_validate(payload)


def test_catalog_rejects_a_group_listed_twice() -> None:
    payload = _catalog_payload()
    payload["groups"][1]["group"] = payload["groups"][0]["group"]
    with pytest.raises(ValidationError, match="group is listed twice"):
        SinkCatalog.model_validate(payload)


def test_catalog_rejects_a_label_under_two_kinds() -> None:
    payload = _catalog_payload()
    shared = payload["groups"][0]["kinds"][0]["patterns"][0]
    payload["groups"][1]["kinds"][0]["patterns"].append(shared)
    with pytest.raises(ValidationError, match="under two kinds"):
        SinkCatalog.model_validate(payload)


# --- Build -------------------------------------------------------------------------


def test_catalog_has_one_entry_for_each_primitive_type() -> None:
    kinds = [entry.kind for entry in build_sink_catalog().kinds()]
    assert sorted(kinds) == sorted(PrimitiveType)
    assert len(kinds) == len(set(kinds))


def test_catalog_assigns_each_scanner_label_to_the_kind_the_pipeline_maps_it_to() -> None:
    catalog = build_sink_catalog()
    listed = [pattern for entry in catalog.kinds() for pattern in entry.patterns]
    assert sorted(listed) == sorted(scanner_patterns())
    for entry in catalog.kinds():
        for pattern in entry.patterns:
            assert map_matched_pattern_to_primitive(pattern) is entry.kind


def test_catalog_uses_every_group_and_titles_are_distinct() -> None:
    catalog = build_sink_catalog()
    assert [group.group for group in catalog.groups] == list(SinkGroup)
    titles = [entry.title for entry in catalog.kinds()] + [group.title for group in catalog.groups]
    assert len(set(titles)) == len(titles)
    for entry in catalog.kinds():
        assert entry.summary.endswith(".")
        assert "`" not in entry.summary and "<" not in entry.summary
        assert "|" not in entry.summary


def test_indirect_group_holds_the_kinds_another_contract_checks() -> None:
    groups = {
        group.group: [entry.kind for entry in group.kinds] for group in build_sink_catalog().groups
    }
    assert groups[SinkGroup.INDIRECT] == [
        PrimitiveType.ERC1271,
        PrimitiveType.ERC2612_PERMIT,
        PrimitiveType.ERC721_PERMIT,
        PrimitiveType.PERMIT2,
        PrimitiveType.ERC4337_VALIDATION,
        PrimitiveType.ERC4337_AGGREGATOR,
    ]
    assert groups[SinkGroup.PRECOMPILE] == [
        PrimitiveType.BN254_PRECOMPILE,
        PrimitiveType.BLS12_PRECOMPILE,
        PrimitiveType.MODEXP_PRECOMPILE,
    ]


def test_patterns_by_kind_groups_labels_in_scanner_order() -> None:
    grouped = patterns_by_kind(("0x01", "ecrecover", "0x06", "permit", "0x08"))
    assert grouped == {
        PrimitiveType.ECRECOVER: ["0x01", "ecrecover"],
        PrimitiveType.BN254_PRECOMPILE: ["0x06", "0x08"],
        PrimitiveType.ERC2612_PERMIT: ["permit"],
    }


def test_build_fails_when_a_kind_has_no_scanner_label() -> None:
    without_rsa = tuple(pattern for pattern in scanner_patterns() if pattern != "RSA.")
    with pytest.raises(SinkCatalogError, match="incomplete"):
        build_sink_catalog(without_rsa)


def test_build_fails_when_a_label_has_no_kind() -> None:
    with pytest.raises(ValueError, match="unsupported matched_pattern"):
        build_sink_catalog((*scanner_patterns(), "Ed25519."))


def test_build_fails_when_a_kind_has_no_text(monkeypatch: pytest.MonkeyPatch) -> None:
    """A new ``PrimitiveType`` without catalogue text must stop the build."""
    text = dict(sink_catalog._KIND_TEXT)
    del text[PrimitiveType.PERMIT2]
    monkeypatch.setattr(sink_catalog, "_KIND_TEXT", text)
    with pytest.raises(SinkCatalogError, match="without text: PERMIT2"):
        build_sink_catalog()


# --- Write, load and command line --------------------------------------------------


def test_write_then_load_returns_the_same_catalog(tmp_path: Path) -> None:
    path = tmp_path / "data" / "sink_kinds.json"
    catalog = build_sink_catalog()
    write_sink_catalog(catalog, path)
    assert load_sink_catalog(path) == catalog
    assert path.read_text(encoding="utf-8").endswith("}\n")


def test_load_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(SinkCatalogError, match="not found"):
        load_sink_catalog(tmp_path / "absent.json")


@pytest.mark.parametrize("content", ["", "not json", "[]", "{}", '{"groups": []}'])
def test_load_invalid_file_raises(tmp_path: Path, content: str) -> None:
    path = tmp_path / "sink_kinds.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(SinkCatalogError, match="invalid sink catalogue"):
        load_sink_catalog(path)


def test_readme_block_has_one_row_for_each_kind() -> None:
    catalog = build_sink_catalog()
    block = render_readme_block(catalog)
    lines = block.splitlines()
    assert lines[0] == README_BLOCK_START
    assert lines[-1] == README_BLOCK_END
    rows = lines[3:-1]
    assert len(rows) == len(PrimitiveType)
    for row, entry in zip(rows, catalog.kinds(), strict=True):
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert cells[0] == f"`{entry.kind.value}`"
        assert cells[1] == entry.summary
        assert cells[2] == ", ".join(f"`{pattern}`" for pattern in entry.patterns)


def test_replace_readme_block_swaps_only_the_block() -> None:
    text = f"before\n{README_BLOCK_START}\nold\n{README_BLOCK_END}\nafter\n"
    replaced = replace_readme_block(text, f"{README_BLOCK_START}\nnew\n{README_BLOCK_END}")
    assert replaced == f"before\n{README_BLOCK_START}\nnew\n{README_BLOCK_END}\nafter\n"


@pytest.mark.parametrize(
    "text",
    [
        "no markers",
        f"{README_BLOCK_START} only a start",
        f"only an end {README_BLOCK_END}",
        f"{README_BLOCK_START}{README_BLOCK_END}{README_BLOCK_START}{README_BLOCK_END}",
        f"{README_BLOCK_END} reversed {README_BLOCK_START}",
    ],
)
def test_replace_readme_block_rejects_bad_markers(text: str) -> None:
    with pytest.raises(SinkCatalogError):
        replace_readme_block(text, "block")


def test_update_readme_writes_the_block(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text(f"# T\n\n{README_BLOCK_START}\n{README_BLOCK_END}\n\nend\n", encoding="utf-8")
    catalog = build_sink_catalog()
    update_readme(catalog, readme)
    text = readme.read_text(encoding="utf-8")
    assert render_readme_block(catalog) in text
    assert text.startswith("# T\n") and text.endswith("\nend\n")
    update_readme(catalog, readme)
    assert readme.read_text(encoding="utf-8") == text


def test_cli_writes_both_copies(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "sink_kinds.json"
    readme = tmp_path / "README.md"
    readme.write_text(f"{README_BLOCK_START}\n{README_BLOCK_END}\n", encoding="utf-8")
    assert main(["--output", str(output), "--readme", str(readme)]) == 0
    assert load_sink_catalog(output) == build_sink_catalog()
    assert render_readme_block(build_sink_catalog()) in readme.read_text(encoding="utf-8")
    printed = capsys.readouterr().out
    assert f"{len(PrimitiveType)} sink kinds" in printed
    assert f"{len(scanner_patterns())} pattern labels" in printed


def test_cli_fails_when_the_readme_has_no_block(tmp_path: Path) -> None:
    readme = tmp_path / "README.md"
    readme.write_text("no block here\n", encoding="utf-8")
    with pytest.raises(SinkCatalogError):
        main(["--output", str(tmp_path / "out.json"), "--readme", str(readme)])


# --- Published copies --------------------------------------------------------------


def test_published_catalog_matches_a_fresh_build() -> None:
    assert DEFAULT_OUTPUT == WEBSITE / "data" / "sink_kinds.json"
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_sink_catalog(
        build_sink_catalog()
    ), REGENERATE
    assert load_sink_catalog() == build_sink_catalog(), REGENERATE


def test_readme_block_matches_a_fresh_render() -> None:
    text = README.read_text(encoding="utf-8")
    assert render_readme_block(build_sink_catalog()) in text, REGENERATE
    assert "python -m pipeline.sink_catalog" in text


def test_readme_no_longer_claims_full_recall_or_the_old_precompile_list() -> None:
    """Regression: the overview listed five precompile ranges and claimed 100% recall."""
    text = README.read_text(encoding="utf-8")
    overview = text[text.index("## Overview") : text.index("## Quick Start")]
    assert "100% recall" not in overview
    assert "Regex/AST" not in overview
    assert "(`0x01`, `0x05`–`0x08`, `0x0b`–`0x11`)" not in overview
    assert "held-out benchmark" in overview


# --- Homepage ----------------------------------------------------------------------


def test_homepage_sink_list_is_filled_from_the_data_file() -> None:
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    section = _section(html)
    assert 'id="sink-kinds"' in section
    assert f'"data/{DEFAULT_OUTPUT.name}"' in script
    assert '"#sink-kinds"' in script
    assert "bootSinkKinds();" in script


def test_homepage_holds_no_typed_in_sink_list() -> None:
    """Regression: the page listed five hand-typed items and went stale."""
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    section = _section(html)
    assert "<li" not in section
    assert "OpenZeppelin helpers that wrap the same curve" not in html
    assert "0x01, 0x05 to 0x08" not in html
    catalog = build_sink_catalog()
    for entry in catalog.kinds():
        assert entry.kind.value not in section
        assert entry.summary not in html
    for pattern in scanner_patterns():
        assert f">{pattern}<" not in section


def test_homepage_has_loading_and_error_states_for_sink_kinds() -> None:
    section = _section((WEBSITE / "index.html").read_text(encoding="utf-8"))
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert 'id="sink-kinds-status"' in section
    assert "Loading the list of sink kinds." in section
    assert "The list of sink kinds could not be loaded." in script
    assert "status.hidden = true" in script


def test_homepage_script_only_reads_keys_the_catalog_has() -> None:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    start = script.index("const SINK_KINDS_URL")
    body = script[start:]
    assert set(re.findall(r"\bcatalog\.([a-z_]+)", body)) == set(SinkCatalog.model_fields)
    assert set(re.findall(r"\bgroup\.([a-z_]+)", body)) == set(SinkGroupEntry.model_fields)
    used_kind_keys = set(re.findall(r"\bkind\.([a-z_]+)", body)) - {"join"}
    assert used_kind_keys == set(SinkKindEntry.model_fields)


def test_homepage_script_writes_text_not_markup() -> None:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    body = script[script.index("const SINK_KINDS_URL") :]
    assert "innerHTML" not in body
    assert body.count("textContent") >= 4


def test_sink_list_styles_exist() -> None:
    css = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    assert ".sink-labels" in css
    assert ".sink-groups h3" in css


# --- Architecture ------------------------------------------------------------------


def test_catalog_module_does_not_import_llm_sdks() -> None:
    source = (REPO_ROOT / "src" / "pipeline" / "sink_catalog.py").read_text(encoding="utf-8")
    for sdk in ("openai", "anthropic", "httpx", "requests"):
        assert f"import {sdk}" not in source
        assert f"from {sdk}" not in source


def test_scanner_label_list_needs_no_schema_or_llm_import() -> None:
    source = (REPO_ROOT / "src" / "scanner" / "sink_scanner.py").read_text(encoding="utf-8")
    assert "from llm" not in source and "import llm" not in source
    assert "from pipeline" not in source
