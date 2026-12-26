"""Scanning a set of sources held in memory, and the imports followed inside it (issue #137)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from scanner import imports as imports_module
from scanner import limits, source_set
from scanner.imports import MAX_IMPORT_DEPTH
from scanner.limits import (
    MAX_REMAPPINGS,
    MAX_SOURCE_CHARS,
    MAX_SOURCE_NAME_CHARS,
    MAX_SOURCE_SET_CHARS,
    MAX_SOURCE_SET_FILES,
    ScanLimitError,
)
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source
from scanner.source_set import (
    Reach,
    Remapping,
    check_untrusted_source_set,
    parse_remapping,
    parse_remappings,
    reachable_sources,
    remap_import,
    resolve_set_import,
    scan_solidity_source_set,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TIME_BUDGET_SECONDS = 5.0

CONSTANTS = "address constant MODEXP = address(0x05);\n"
CALLER = (
    'import "./Constants.sol";\n'
    "contract A {\n"
    "    function f(bytes memory input) external view returns (bool ok) {\n"
    "        (ok, ) = MODEXP.staticcall(input);\n"
    "    }\n"
    "}\n"
)
ECRECOVER = (
    "contract E {\n"
    "    function f(bytes32 h) external pure {\n"
    "        ecrecover(h, 0, 0, 0);\n"
    "    }\n"
    "}\n"
)


def _caller(import_path: str) -> str:
    return CALLER.replace("./Constants.sol", import_path)


def _where(findings: list[dict[str, str | int]]) -> list[tuple[str, int, str]]:
    return [
        (str(item["file_path"]), int(item["line_number"]), str(item["matched_pattern"]))
        for item in findings
    ]


# --- A set gives what the same files give on disk -----------------------------------------------

DISK_ROOTS = [
    "evals/golden_dataset",
    "evals/heldout_dataset/sources",
    "evals/untouched_dataset/sources",
    "corpus/sources",
    "website/samples",
]


@pytest.mark.parametrize("relative_root", DISK_ROOTS)
def test_set_gives_the_findings_the_same_files_give_on_disk(relative_root: str) -> None:
    root = REPO_ROOT / relative_root
    paths = sorted(root.rglob("*.sol"))
    assert paths
    sources = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8") for path in paths
    }
    expected: list[dict[str, str | int]] = []
    for name in sorted(sources):
        for finding in scan_solidity_file(str(root / name)):
            expected.append({**finding, "file_path": name})
    assert expected
    assert scan_solidity_source_set(sources) == expected


def test_set_resolves_the_imported_constants_the_heldout_benchmark_depends_on() -> None:
    """Without imports the scanner reports none of these sinks, so this checks they are followed."""
    root = REPO_ROOT / "evals/heldout_dataset/sources"
    sources = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*.sol"))
    }
    with_imports = scan_solidity_source_set(sources)
    alone = [
        finding
        for name in sorted(sources)
        for finding in scan_solidity_source(sources[name], file_path=name)
    ]
    assert len(with_imports) - len(alone) == 11


# --- Imports inside a set -------------------------------------------------------------------------


def test_relative_import_is_followed_inside_the_set() -> None:
    sources = {"src/A.sol": CALLER, "src/Constants.sol": CONSTANTS}
    assert _where(scan_solidity_source_set(sources)) == [("src/A.sol", 4, "0x05")]


def test_import_that_names_no_source_in_the_set_is_not_followed() -> None:
    assert scan_solidity_source_set({"src/A.sol": CALLER}) == []
    assert scan_solidity_source_set({"src/A.sol": CALLER, "other/Constants.sol": CONSTANTS}) == []


@pytest.mark.parametrize(
    ("importer", "import_path", "target"),
    [
        ("src/A.sol", "./Constants.sol", "src/Constants.sol"),
        ("src/A.sol", "../lib/Constants.sol", "lib/Constants.sol"),
        ("src/deep/er/A.sol", "../../Constants.sol", "src/Constants.sol"),
        ("A.sol", "./Constants.sol", "Constants.sol"),
        ("A.sol", "./lib/../Constants.sol", "Constants.sol"),
        (
            "/home/dev/project/contracts/A.sol",
            "./Constants.sol",
            "/home/dev/project/contracts/Constants.sol",
        ),
        ("src/A.sol", "@pkg/Constants.sol", "@pkg/Constants.sol"),
        ("src/A.sol", "pkg/src/Constants.sol", "pkg/src/Constants.sol"),
        ("src/A.sol", "Constants.sol", "Constants.sol"),
    ],
)
def test_import_resolves_to_the_named_source(importer: str, import_path: str, target: str) -> None:
    sources = {importer: _caller(import_path), target: CONSTANTS}
    assert resolve_set_import(importer, import_path, sources) == target
    assert _where(scan_solidity_source_set(sources)) == [(importer, 4, "0x05")]


@pytest.mark.parametrize(
    ("importer", "import_path", "present"),
    [
        ("src/A.sol", "./Constants.sol", "Constants.sol"),
        ("src/A.sol", "../Constants.sol", "src/Constants.sol"),
        ("A.sol", "../Constants.sol", "Constants.sol"),
        ("src/A.sol", "Constants.sol", "src/Constants.sol"),
        ("src/A.sol", "./Constants", "src/Constants"),
        ("src/A.sol", "./Constants.json", "src/Constants.json"),
        ("src/A.sol", "./constants.sol", "src/Constants.sol"),
        ("src/A.sol", "/etc/passwd", "/etc/passwd"),
        ("src/A.sol", "https://example.org/Constants.sol", "Constants.sol"),
    ],
)
def test_import_that_does_not_name_a_solidity_source_resolves_to_nothing(
    importer: str, import_path: str, present: str
) -> None:
    sources = {importer: _caller(import_path), present: CONSTANTS}
    assert resolve_set_import(importer, import_path, sources) is None
    assert scan_solidity_source_set(sources) == []


def test_named_import_brings_in_only_the_listed_constant() -> None:
    constants = CONSTANTS + "address constant OTHER = address(0x06);\n"
    wanted = CALLER.replace('import "./Constants.sol";', 'import {MODEXP} from "./Constants.sol";')
    unwanted = CALLER.replace('import "./Constants.sol";', 'import {OTHER} from "./Constants.sol";')
    assert len(scan_solidity_source_set({"A.sol": wanted, "Constants.sol": constants})) == 1
    assert scan_solidity_source_set({"A.sol": unwanted, "Constants.sol": constants}) == []


def test_import_is_followed_through_a_chain_and_a_cycle_ends() -> None:
    sources = {
        "A.sol": CALLER.replace("./Constants.sol", "./B.sol"),
        "B.sol": 'import "./C.sol";\nimport "./A.sol";\n',
        "C.sol": 'import "./B.sol";\n' + CONSTANTS,
    }
    assert _where(scan_solidity_source_set(sources)) == [("A.sol", 4, "0x05")]


def test_source_that_imports_itself_ends() -> None:
    sources = {"A.sol": 'import "./A.sol";\n' + CALLER.replace('import "./Constants.sol";\n', "")}
    assert scan_solidity_source_set(sources) == []


def _chain(length: int) -> dict[str, str]:
    """``A.sol`` imports ``L1.sol``, which imports ``L2.sol``, and so on; the last declares."""
    sources = {"A.sol": _caller("./L1.sol")}
    for index in range(1, length):
        sources[f"L{index}.sol"] = f'import "./L{index + 1}.sol";\n'
    sources[f"L{length}.sol"] = CONSTANTS
    return sources


@pytest.mark.parametrize(
    ("length", "found"),
    [(1, True), (MAX_IMPORT_DEPTH, True), (MAX_IMPORT_DEPTH + 1, False), (40, False)],
)
def test_import_chain_is_followed_to_the_depth_limit(length: int, found: bool) -> None:
    assert bool(scan_solidity_source_set(_chain(length))) is found


def test_sources_read_for_one_scanned_source_are_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    imports = "".join(f'import "./L{index}.sol";\n' for index in range(1, 7))
    sources = {"A.sol": imports + CALLER.replace('import "./Constants.sol";\n', "")}
    for index in range(1, 6):
        sources[f"L{index}.sol"] = "uint256 constant UNUSED = 1;\n"
    sources["L6.sol"] = CONSTANTS
    assert len(scan_solidity_source_set(sources)) == 1
    monkeypatch.setattr(imports_module, "MAX_IMPORTED_FILES", 5)
    assert scan_solidity_source_set(sources) == []
    monkeypatch.setattr(imports_module, "MAX_IMPORTED_FILES", 6)
    assert len(scan_solidity_source_set(sources)) == 1


def test_limit_on_sources_read_counts_each_scanned_source_apart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: the shared parse cache must not use up a later source's allowance."""
    monkeypatch.setattr(imports_module, "MAX_IMPORTED_FILES", 1)
    sources = {
        "A.sol": _caller("./CA.sol"),
        "B.sol": _caller("./CB.sol"),
        "CA.sol": CONSTANTS,
        "CB.sol": CONSTANTS,
    }
    assert _where(scan_solidity_source_set(sources)) == [("A.sol", 4, "0x05"), ("B.sol", 4, "0x05")]


def test_each_source_is_parsed_once_for_the_whole_set(monkeypatch: pytest.MonkeyPatch) -> None:
    parsed: list[str] = []
    real = imports_module.parse_source

    def counting(source: str) -> imports_module.ParsedSource:
        parsed.append(source)
        return real(source)

    monkeypatch.setattr(imports_module, "parse_source", counting)
    sources = {f"A{index}.sol": CALLER for index in range(20)}
    sources["Constants.sol"] = CONSTANTS
    assert len(scan_solidity_source_set(sources)) == 20
    assert parsed == [CONSTANTS]


def test_imported_source_past_the_single_file_limit_is_skipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sources = {"A.sol": CALLER, "Constants.sol": CONSTANTS}
    monkeypatch.setattr(source_set, "MAX_IMPORTED_FILE_BYTES", len(CONSTANTS))
    assert len(scan_solidity_source_set(sources)) == 1
    monkeypatch.setattr(source_set, "MAX_IMPORTED_FILE_BYTES", len(CONSTANTS) - 1)
    assert scan_solidity_source_set(sources) == []


# --- Remappings -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("pkg/=lib/pkg/src/", Remapping("", "pkg/", "lib/pkg/src/")),
        (":pkg/=lib/pkg/src/", Remapping("", "pkg/", "lib/pkg/src/")),
        ("src/:pkg/=lib/pkg/", Remapping("src/", "pkg/", "lib/pkg/")),
        ("pkg/=", Remapping("", "pkg/", "")),
        ("@a/b=c=d", Remapping("", "@a/b", "c=d")),
        ("a:b:c=d", Remapping("a", "b:c", "d")),
    ],
)
def test_remapping_is_read(text: str, expected: Remapping) -> None:
    assert parse_remapping(text) == expected


@pytest.mark.parametrize(
    "text", ["", "pkg/", "=lib/", ":=lib/", "ctx:=lib/", "p=" + "t" * MAX_SOURCE_NAME_CHARS]
)
def test_text_that_is_not_a_remapping_is_skipped(text: str) -> None:
    assert parse_remapping(text) is None
    assert parse_remappings([text, "a/=b/"]) == (Remapping("", "a/", "b/"),)


def test_remappings_past_the_limit_are_ignored() -> None:
    texts = [f"p{index}/=t{index}/" for index in range(MAX_REMAPPINGS + 5)]
    kept = parse_remappings(texts)
    assert len(kept) == MAX_REMAPPINGS
    assert kept[-1] == Remapping("", f"p{MAX_REMAPPINGS - 1}/", f"t{MAX_REMAPPINGS - 1}/")
    assert parse_remappings([]) == ()


@pytest.mark.parametrize(
    ("remappings", "importer", "expected"),
    [
        ([], "src/A.sol", "pkg/C.sol"),
        (["pkg/=lib/pkg/"], "src/A.sol", "lib/pkg/C.sol"),
        (["other/=lib/other/"], "src/A.sol", "pkg/C.sol"),
        (["pkg/=one/", "pkg/=two/"], "src/A.sol", "two/C.sol"),
        (["p=short/", "pkg/=long/"], "src/A.sol", "long/C.sol"),
        (["pkg/=long/", "p=short/"], "src/A.sol", "long/C.sol"),
        (["pkg/=any/", "src/:pkg/=ctx/"], "src/A.sol", "ctx/C.sol"),
        (["src/:pkg/=ctx/", "pkg/=any/"], "src/A.sol", "ctx/C.sol"),
        (["pkg/=any/", "src/:pkg/=ctx/"], "test/A.sol", "any/C.sol"),
        (["src/:p=ctx/", "pkg/=any/"], "src/A.sol", "ctx/kg/C.sol"),
        (["pkg/="], "src/A.sol", "C.sol"),
    ],
)
def test_remapping_is_chosen_as_the_compiler_chooses(
    remappings: list[str], importer: str, expected: str
) -> None:
    assert remap_import(importer, "pkg/C.sol", parse_remappings(remappings)) == expected


def test_remapped_import_is_followed() -> None:
    sources = {"src/A.sol": _caller("pkg/Constants.sol"), "lib/pkg/src/Constants.sol": CONSTANTS}
    assert scan_solidity_source_set(sources) == []
    found = scan_solidity_source_set(sources, remappings=[":pkg/=lib/pkg/src/"])
    assert _where(found) == [("src/A.sol", 4, "0x05")]


def test_import_path_as_written_is_tried_when_the_remapped_name_is_missing() -> None:
    sources = {"src/A.sol": _caller("pkg/Constants.sol"), "pkg/Constants.sol": CONSTANTS}
    found = scan_solidity_source_set(sources, remappings=["pkg/=lib/nowhere/"])
    assert _where(found) == [("src/A.sol", 4, "0x05")]


def test_relative_import_is_not_remapped() -> None:
    sources = {"src/A.sol": CALLER, "lib/Constants.sol": CONSTANTS}
    assert scan_solidity_source_set(sources, remappings=["./=lib/", "src/=lib/"]) == []


# --- The sources one source brings in -------------------------------------------------------------


def test_reach_is_the_start_and_everything_it_imports() -> None:
    sources = {
        "src/A.sol": 'import "./B.sol";\nimport {X} from "../lib/C.sol";\n',
        "src/B.sol": 'import * as D from "./deep/D.sol";\n',
        "src/deep/D.sol": 'import "../A.sol";\nimport "./E.sol" as E;\n',
        "src/deep/E.sol": "",
        "lib/C.sol": "",
        "lib/Unused.sol": 'import "./C.sol";\n',
        "copy/src/B.sol": "",
    }
    reach = reachable_sources(sources, "src/A.sol")
    assert reach.names == {
        "src/A.sol",
        "src/B.sol",
        "src/deep/D.sol",
        "src/deep/E.sol",
        "lib/C.sol",
    }
    assert reach.unresolved == 0


def test_reach_of_a_source_without_imports_is_itself() -> None:
    assert reachable_sources({"A.sol": ECRECOVER, "B.sol": ECRECOVER}, "A.sol") == Reach(
        names=frozenset({"A.sol"}), unresolved=0
    )


def test_reach_counts_each_import_that_names_no_source_in_the_set() -> None:
    sources = {
        "A.sol": 'import "./B.sol";\nimport "./Missing.sol";\nimport "pkg/Missing.sol";\n',
        "B.sol": 'import "./Missing.sol";\nimport "./notes.txt";\n',
        "notes.txt": "",
    }
    reach = reachable_sources(sources, "A.sol")
    assert reach.names == {"A.sol", "B.sol"}
    assert reach.unresolved == 4


def test_reach_follows_remapped_imports() -> None:
    sources = {"src/A.sol": 'import "pkg/C.sol";\n', "lib/pkg/C.sol": "", "pkg/C.sol": ""}
    assert reachable_sources(sources, "src/A.sol", ["pkg/=lib/pkg/"]).names == {
        "src/A.sol",
        "lib/pkg/C.sol",
    }
    assert reachable_sources(sources, "src/A.sol").names == {"src/A.sol", "pkg/C.sol"}


def test_reach_goes_past_the_depth_and_file_limits_of_constant_lookup() -> None:
    """Which sources a contract uses must not be cut short, or sinks would be missed."""
    length = 3 * max(MAX_IMPORT_DEPTH, imports_module.MAX_IMPORTED_FILES)
    sources = {f"S{index}.sol": f'import "./S{index + 1}.sol";\n' for index in range(length)}
    sources[f"S{length}.sol"] = ""
    reach = reachable_sources(sources, "S0.sol")
    assert len(reach.names) == length + 1
    assert reach.unresolved == 0


def test_reach_ignores_an_import_in_a_comment_or_a_string() -> None:
    sources = {
        "A.sol": (
            '// import "./B.sol";\n'
            '/* import "./B.sol"; */\n'
            "string constant S = \"import './B.sol';\";\n"
        ),
        "B.sol": "",
    }
    assert reachable_sources(sources, "A.sol").names == {"A.sol"}


@pytest.mark.parametrize("line_end", ["\r\n", "\r"])
def test_reach_reads_other_line_ends(line_end: str) -> None:
    text = "// a comment\nimport './B.sol';\n".replace("\n", line_end)
    assert reachable_sources({"A.sol": text, "B.sol": ""}, "A.sol").names == {"A.sol", "B.sol"}


@pytest.mark.parametrize("start", ["Missing.sol", "", "notes.txt", "A.vy"])
def test_reach_needs_a_solidity_source_of_the_set_to_start_from(start: str) -> None:
    sources = {"A.sol": "", "notes.txt": "", "A.vy": ""}
    with pytest.raises(ValueError, match="not a Solidity source in the set"):
        reachable_sources(sources, start)


def test_reach_of_a_large_tangled_set_is_found_in_time() -> None:
    count = 400
    everything = "".join(f'import "./S{index}.sol";\n' for index in range(count))
    sources = {f"S{index}.sol": everything for index in range(count)}
    started = time.perf_counter()
    reach = reachable_sources(sources, "S0.sol")
    assert len(reach.names) == count
    assert time.perf_counter() - started < TIME_BUDGET_SECONDS


# --- What is scanned and how it is reported -------------------------------------------------------


def test_findings_come_in_name_order_then_line_order() -> None:
    sources = {"b/E.sol": ECRECOVER, "a/E.sol": ECRECOVER + ECRECOVER, "C.sol": ECRECOVER}
    assert _where(scan_solidity_source_set(sources)) == [
        ("C.sol", 3, "ecrecover"),
        ("a/E.sol", 3, "ecrecover"),
        ("a/E.sol", 8, "ecrecover"),
        ("b/E.sol", 3, "ecrecover"),
    ]


@pytest.mark.parametrize("name", ["E.vy", "E.yul", "E.sol.txt", "E", "metadata.json", "E.SOL"])
def test_source_that_is_not_named_as_solidity_is_not_scanned(name: str) -> None:
    assert scan_solidity_source_set({name: ECRECOVER}) == []


def test_empty_set_has_no_findings() -> None:
    assert scan_solidity_source_set({}) == []
    assert scan_solidity_source_set({"A.sol": ""}) == []


@pytest.mark.parametrize("line_end", ["\r\n", "\r"])
def test_other_line_ends_are_read_as_newlines(line_end: str) -> None:
    """An imported source is normalised too: a ``//`` comment must end at its line end."""
    commented = "// The address of the modexp precompile.\n" + CONSTANTS
    sources = {
        "A.sol": CALLER.replace("\n", line_end),
        "Constants.sol": commented.replace("\n", line_end),
    }
    (finding,) = scan_solidity_source_set(sources)
    assert finding["line_number"] == 4
    assert "\r" not in str(finding["context_window"])


def test_finding_matches_a_scan_of_the_one_source() -> None:
    (from_set,) = scan_solidity_source_set({"dir/E.sol": ECRECOVER}, window_size=1)
    (alone,) = scan_solidity_source(ECRECOVER, file_path="dir/E.sol", window_size=1)
    assert from_set == alone
    assert set(from_set) == {
        "file_path",
        "line_number",
        "matched_pattern",
        "sink_line",
        "context_window",
        "signer_support",
        "signer_note",
        "signer_order",
        "expected_signer",
        "signature_form",
        "key_check_note",
        "key_check_call",
    }


def test_name_is_reported_as_given_and_never_touches_the_disk(tmp_path: Path) -> None:
    hostile = f"../../../../{tmp_path.name}/planted.sol"
    (finding,) = scan_solidity_source_set({hostile: ECRECOVER})
    assert finding["file_path"] == hostile
    assert list(tmp_path.iterdir()) == []


def test_import_cannot_reach_a_file_on_disk(tmp_path: Path) -> None:
    (tmp_path / "Constants.sol").write_text(CONSTANTS, encoding="utf-8")
    importer = str(tmp_path / "A.sol")
    assert scan_solidity_source_set({importer: CALLER}) == []
    assert (
        len(
            scan_solidity_source_set({importer: CALLER, str(tmp_path / "Constants.sol"): CONSTANTS})
        )
        == 1
    )


# --- Limits while scanning ------------------------------------------------------------------------


def test_findings_are_limited_across_the_whole_set() -> None:
    sources = {f"E{index}.sol": ECRECOVER for index in range(3)}
    assert len(scan_solidity_source_set(sources, max_findings=3)) == 3
    with pytest.raises(ScanLimitError, match="more than 2 findings"):
        scan_solidity_source_set(sources, max_findings=2)
    with pytest.raises(ScanLimitError, match="more than 0 findings"):
        scan_solidity_source_set(sources, max_findings=0)


def test_quoted_source_is_limited_across_the_whole_set() -> None:
    sources = {f"E{index}.sol": ECRECOVER for index in range(3)}
    findings = scan_solidity_source_set(sources)
    quoted = sum(len(str(f["sink_line"])) + len(str(f["context_window"])) for f in findings)
    assert len(scan_solidity_source_set(sources, max_context_chars=quoted)) == 3
    with pytest.raises(ScanLimitError, match=f"quote more than {quoted - 1} characters"):
        scan_solidity_source_set(sources, max_context_chars=quoted - 1)


def test_imported_constants_are_limited_across_the_whole_set() -> None:
    sources = {f"A{index}.sol": CALLER for index in range(4)}
    sources["Constants.sol"] = CONSTANTS
    rendered = len("address constant MODEXP = address(0x05);\n")
    assert len(scan_solidity_source_set(sources, max_imported_chars=4 * rendered)) == 4
    with pytest.raises(ScanLimitError, match="imports make more than"):
        scan_solidity_source_set(sources, max_imported_chars=4 * rendered - 1)
    assert len(scan_solidity_source_set(sources)) == 4


# --- The check on a set from an untrusted caller --------------------------------------------------


def test_ordinary_set_passes_the_check() -> None:
    check_untrusted_source_set({"src/A.sol": CALLER, "src/Constants.sol": CONSTANTS})
    check_untrusted_source_set({"A.sol": "", "notes.txt": "x"})
    check_untrusted_source_set({"n" * MAX_SOURCE_NAME_CHARS: "x", "A.sol": "x"})


@pytest.mark.parametrize(
    ("sources", "message"),
    [
        ({}, "holds no source"),
        ({"A.vy": "x"}, "holds no Solidity source"),
        ({"": "x", "A.sol": "x"}, "must hold 1 to"),
        ({"n" * (MAX_SOURCE_NAME_CHARS + 1): "x", "A.sol": "x"}, "must hold 1 to"),
        ({"A\n.sol": "x"}, "not allowed in a name"),
        ({"A\x00.sol": "x"}, "not allowed in a name"),
        ({"A\x1b[2K.sol": "x"}, "not allowed in a name"),
        ({"A‮.sol": "x"}, "not allowed in a name"),
        ({"A​.sol": "x"}, "not allowed in a name"),
        ({"A\ud800.sol": "x"}, "not allowed in a name"),
        ({"A.sol": "x" * (MAX_SOURCE_CHARS + 1)}, "a source is longer than"),
    ],
)
def test_set_outside_the_limits_is_refused(sources: dict[str, str], message: str) -> None:
    with pytest.raises(ScanLimitError, match=message):
        check_untrusted_source_set(sources)


def test_set_with_too_many_sources_is_refused() -> None:
    at_limit = {f"{index}.sol": "" for index in range(MAX_SOURCE_SET_FILES)}
    check_untrusted_source_set(at_limit)
    with pytest.raises(ScanLimitError, match=f"more than {MAX_SOURCE_SET_FILES} sources"):
        check_untrusted_source_set({**at_limit, "extra.sol": ""})


def test_set_with_too_many_characters_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_set, "MAX_SOURCE_SET_CHARS", 10)
    check_untrusted_source_set({"A.sol": "x" * 5, "B.sol": "x" * 5})
    with pytest.raises(ScanLimitError, match="more than 10 characters together"):
        check_untrusted_source_set({"A.sol": "x" * 5, "B.sol": "x" * 6})


def test_source_at_the_single_source_limit_passes() -> None:
    check_untrusted_source_set({"A.sol": "x" * MAX_SOURCE_CHARS})


@pytest.mark.parametrize("secret", ["A\x1b[2Ksecret.sol", "s" * (MAX_SOURCE_NAME_CHARS + 1)])
def test_refusal_does_not_repeat_the_name(secret: str) -> None:
    with pytest.raises(ScanLimitError) as raised:
        check_untrusted_source_set({secret: "x", "A.sol": "x"})
    assert "secret" not in str(raised.value)
    assert "sss" not in str(raised.value)
    assert "\x1b" not in str(raised.value)


@pytest.mark.parametrize(
    "name",
    [
        "MAX_SOURCE_SET_FILES",
        "MAX_SOURCE_SET_CHARS",
        "MAX_SOURCE_NAME_CHARS",
        "MAX_SET_IMPORTED_CHARS",
        "MAX_REMAPPINGS",
    ],
)
def test_set_limit_is_a_positive_whole_number(name: str) -> None:
    value = getattr(limits, name)
    assert isinstance(value, int) and not isinstance(value, bool)
    assert value > 0


def test_set_limits_leave_room_for_real_source() -> None:
    assert MAX_SOURCE_SET_FILES >= 500
    assert MAX_SOURCE_SET_CHARS >= 4 * MAX_SOURCE_CHARS
    assert limits.MAX_SET_IMPORTED_CHARS >= MAX_SOURCE_CHARS
    assert MAX_SOURCE_NAME_CHARS >= 255


# --- Sets built to be slow ------------------------------------------------------------------------


def _many_constants(count: int) -> str:
    return "".join(f"address constant C{index} = address(0x05);\n" for index in range(count))


def _timed(sources: dict[str, str], **limits_: int) -> tuple[float, int | str]:
    started = time.perf_counter()
    try:
        outcome: int | str = len(scan_solidity_source_set(sources, **limits_))
    except ScanLimitError as exc:
        outcome = str(exc)
    return time.perf_counter() - started, outcome


def test_many_sources_importing_one_large_file_stop_at_the_import_limit() -> None:
    """Each scanned source reads the big file's constants again, so the total is capped."""
    sources = {f"A{index}.sol": 'import "./Big.sol";\n' for index in range(400)}
    sources["Big.sol"] = _many_constants(5_000)
    elapsed, outcome = _timed(sources, max_imported_chars=2_000_000)
    assert "imports make more than 2000000 characters" in str(outcome)
    assert elapsed < TIME_BUDGET_SECONDS


def test_long_import_cycle_through_every_source_is_scanned_in_time() -> None:
    count = 1_000
    sources = {
        f"S{index}.sol": f'import "./S{(index + 1) % count}.sol";\nuint256 constant K{index} = 1;\n'
        for index in range(count)
    }
    elapsed, outcome = _timed(sources, max_imported_chars=limits.MAX_SET_IMPORTED_CHARS)
    assert outcome == 0
    assert elapsed < TIME_BUDGET_SECONDS


def test_every_source_importing_every_other_is_scanned_in_time() -> None:
    count = 150
    everything = "".join(f'import "./S{index}.sol";\n' for index in range(count))
    sources = {
        f"S{index}.sol": everything + f"uint256 constant K{index} = 1;\n" for index in range(count)
    }
    elapsed, outcome = _timed(sources, max_imported_chars=limits.MAX_SET_IMPORTED_CHARS)
    assert outcome == 0
    assert elapsed < TIME_BUDGET_SECONDS


def test_set_scan_time_grows_in_proportion_to_the_number_of_sources() -> None:
    def build(count: int) -> dict[str, str]:
        sources = {f"A{index}.sol": CALLER + ECRECOVER for index in range(count)}
        sources["Constants.sol"] = CONSTANTS + _many_constants(50)
        return sources

    small, found_small = _timed(build(200))
    large, found_large = _timed(build(800))
    assert (found_small, found_large) == (400, 1_600)
    assert large < max(small, 0.05) * 12


def test_many_remappings_and_many_imports_are_resolved_in_time() -> None:
    remappings = [f"p{index}/=lib/p{index}/" for index in range(MAX_REMAPPINGS)]
    imports = "".join(f'import "p{index % MAX_REMAPPINGS}/C.sol";\n' for index in range(2_000))
    sources = {f"A{index}.sol": imports for index in range(20)}
    elapsed, outcome = _timed(sources, remappings=remappings)  # type: ignore[arg-type]
    assert outcome == 0
    assert elapsed < TIME_BUDGET_SECONDS


# --- Scanning a file is unchanged -----------------------------------------------------------------


def test_file_scan_still_follows_relative_imports_on_disk_only(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text(CALLER, encoding="utf-8")
    assert scan_solidity_file(str(tmp_path / "src" / "A.sol")) == []
    (tmp_path / "src" / "Constants.sol").write_text(CONSTANTS, encoding="utf-8")
    (finding,) = scan_solidity_file(str(tmp_path / "src" / "A.sol"))
    assert finding["line_number"] == 4
    assert scan_solidity_file(str(tmp_path / "src" / "A.sol"), follow_imports=False) == []


def test_file_scan_does_not_follow_a_package_import(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "Constants.sol").write_text(CONSTANTS, encoding="utf-8")
    (tmp_path / "A.sol").write_text(_caller("pkg/Constants.sol"), encoding="utf-8")
    assert scan_solidity_file(str(tmp_path / "A.sol")) == []


def test_import_function_takes_the_place_of_imported_declarations() -> None:
    body = CALLER.replace('import "./Constants.sol";\n', "\n")
    seen: list[tuple[str, str]] = []

    def imported(prepared: str, readable: str) -> str:
        seen.append((prepared, readable))
        return CONSTANTS

    assert len(scan_solidity_source(body, imported_for=imported)) == 1
    assert len(seen) == 1
    assert scan_solidity_source(body) == []
    assert len(scan_solidity_source(body, imported_declarations=CONSTANTS)) == 1
    assert (
        scan_solidity_source(body, imported_declarations=CONSTANTS, imported_for=lambda p, r: "")
        == []
    )


def test_source_set_module_uses_the_standard_library_and_scanner_only() -> None:
    source = (REPO_ROOT / "src" / "scanner" / "source_set.py").read_text(encoding="utf-8")
    imported = [
        line.split()[1] for line in source.splitlines() if line.startswith(("import ", "from "))
    ]
    assert set(imported) <= {
        "__future__",
        "posixpath",
        "unicodedata",
        "collections.abc",
        "dataclasses",
        "scanner.imports",
        "scanner.limits",
        "scanner.signer_support",
        "scanner.sink_scanner",
    }
    assert "open(" not in source
    assert "pathlib" not in source
