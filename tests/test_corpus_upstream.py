"""Upstream locations of stored findings and the per-package summary."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from corpus.index import (
    CorpusEntryResult,
    FindingsIndex,
    IndexedFinding,
    load_findings_index,
    scan_corpus,
)
from corpus.manifest import CorpusError, load_corpus_manifest
from corpus.packages import (
    attach_upstream,
    kind_titles,
    summarise_packages,
    upstream_source,
    with_packages,
)
from corpus.pin import UpstreamPin, load_upstream_pins
from corpus.publish import build_published_index, main
from corpus.upstream import (
    LOCAL_PACKAGE,
    MAX_TAG_CHARS,
    MAX_UPSTREAM_PATH_CHARS,
    KindTotal,
    PackageRow,
    PackageSummary,
    UpstreamSource,
    check_commit,
    check_upstream_path,
    repository_package,
    split_upstream_line_url,
    upstream_line_url,
)
from pipeline.sink_catalog import build_sink_catalog
from schemas.audit_schema import PrimitiveType

REPO_ROOT = Path(__file__).resolve().parents[1]
TRACKED = REPO_ROOT / "corpus" / "tracked_manifest.json"
PINS = REPO_ROOT / "corpus" / "upstream_pins.json"
INDEX_PATH = REPO_ROOT / "website" / "data" / "findings_index.json"
PAGE_SCRIPT = REPO_ROOT / "website" / "index.js"

REPOSITORY = "https://github.com/OpenZeppelin/openzeppelin-contracts"
COMMIT = "69c8def5f222ff96f2b5beff05dfba996368aa79"
OTHER_COMMIT = "bf943f80fec5ac647159d26161446ac5d716a294"
PATH = "contracts/utils/cryptography/ECDSA.sol"
LINE_URL = f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L148"

BAD_REPOSITORIES = [
    "",
    "github.com/a/b",
    "http://github.com/a/b",
    "HTTPS://github.com/a/b",
    "https://github.com/a",
    "https://github.com/a/",
    "https://github.com/a/b/",
    "https://github.com/a/b/c",
    "https://github.com/a/b.git",
    "https://github.com/a/..",
    "https://github.com/a/.",
    "https://github.com/-a/b",
    "https://github.com/" + "a" * 40 + "/b",
    "https://github.com/a/" + "b" * 101,
    "https://github.com/a b/c",
    "https://github.com/a/b?x=1",
    "https://github.com/a/b#x",
    "https://github.com/a/b\n",
    " https://github.com/a/b",
    "https://github.com.evil.example/a/b",
    "https://evil.example/github.com/a/b",
    "https://github.com@evil.example/a/b",
    "https://user@github.com/a/b",
    "https://github.com:443/a/b",
    "https://gitlab.com/a/b",
    "https://raw.githubusercontent.com/a/b",
    "//github.com/a/b",
    "javascript:alert(1)",
    "https://github.com/a/<b>",
    "https://github.com/a/b%2f..",
]
BAD_COMMITS = [
    "",
    COMMIT[:39],
    COMMIT + "0",
    COMMIT.upper(),
    "g" * 40,
    COMMIT + "\n",
    " " + COMMIT[1:],
    "main",
    "v5.1.0",
]
BAD_PATHS = [
    "",
    "/a.sol",
    "a.sol/",
    "a//b.sol",
    ".",
    "..",
    "a/../b.sol",
    "../a.sol",
    "a/./b.sol",
    "a\\b.sol",
    "a b.sol",
    "a.sol?x",
    "a.sol#L1",
    "a%2e.sol",
    "a.sol\n",
    "a/<b>.sol",
    'a".sol',
    "a'.sol",
    "é.sol",
    "a" * (MAX_UPSTREAM_PATH_CHARS + 1),
]
BAD_LINE_URLS = [
    "",
    "javascript:alert(1)",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L0",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L01",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L-1",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L1-L2",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#l148",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L148\n",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}#L148 ",
    f'{REPOSITORY}/blob/{COMMIT}/{PATH}#L148"><img src=x>',
    f"{REPOSITORY}/tree/{COMMIT}/{PATH}#L148",
    f"{REPOSITORY}/blob/main/{PATH}#L148",
    f"{REPOSITORY}/blob/{COMMIT[:39]}/{PATH}#L148",
    f"{REPOSITORY}/blob/{COMMIT.upper()}/{PATH}#L148",
    f"{REPOSITORY}/blob/{COMMIT}/contracts/../ECDSA.sol#L148",
    f"{REPOSITORY}/blob/{COMMIT}//ECDSA.sol#L148",
    f"{REPOSITORY}/blob/{COMMIT}/#L148",
    f"{REPOSITORY}.git/blob/{COMMIT}/{PATH}#L148",
    f"https://github.com.evil.example/a/b/blob/{COMMIT}/{PATH}#L148",
    f"http://github.com/a/b/blob/{COMMIT}/{PATH}#L148",
    f"https://github.com/a/blob/{COMMIT}/{PATH}#L148",
    f"{REPOSITORY}/blob/{COMMIT}/{PATH}?plain=1#L148",
]


def _published() -> FindingsIndex:
    return load_findings_index(INDEX_PATH)


# --- Addresses -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("repository", "package"),
    [
        (REPOSITORY, "OpenZeppelin/openzeppelin-contracts"),
        ("https://github.com/vectorized/solady", "vectorized/solady"),
        ("https://github.com/a/b", "a/b"),
        ("https://github.com/a-b/c.d_e-f", "a-b/c.d_e-f"),
        ("https://github.com/" + "a" * 39 + "/" + "b" * 100, "a" * 39 + "/" + "b" * 100),
    ],
)
def test_repository_package_names_the_owner_and_repository(repository: str, package: str) -> None:
    assert repository_package(repository) == package


@pytest.mark.parametrize("repository", BAD_REPOSITORIES)
def test_repository_package_refuses_other_addresses(repository: str) -> None:
    with pytest.raises(ValueError, match="repository"):
        repository_package(repository)


def test_check_commit_accepts_a_full_lowercase_id() -> None:
    assert check_commit(COMMIT) == COMMIT


@pytest.mark.parametrize("commit", BAD_COMMITS)
def test_check_commit_refuses_other_values(commit: str) -> None:
    with pytest.raises(ValueError, match="commit"):
        check_commit(commit)


@pytest.mark.parametrize(
    "path",
    [
        PATH,
        "a.sol",
        "packages/contracts-bedrock/src/universal/SafeSigners.sol",
        "src/v0.8/vrf/VRF.sol",
        "a/@scope/b+c/d-e_f.sol",
        "...sol",
        "a" * MAX_UPSTREAM_PATH_CHARS,
    ],
)
def test_check_upstream_path_accepts_plain_relative_paths(path: str) -> None:
    assert check_upstream_path(path) == path


@pytest.mark.parametrize("path", BAD_PATHS)
def test_check_upstream_path_refuses_other_paths(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        check_upstream_path(path)


def test_upstream_line_url_is_the_blob_address_with_a_line() -> None:
    assert upstream_line_url(REPOSITORY, COMMIT, PATH, 148) == LINE_URL
    assert upstream_line_url(REPOSITORY, COMMIT, PATH, 1).endswith("#L1")


@pytest.mark.parametrize("line", [0, -1, True, False, 1.0, 1.5, "1", None])
def test_upstream_line_url_refuses_a_line_that_is_not_a_positive_whole_number(line: Any) -> None:
    with pytest.raises(ValueError, match="line number"):
        upstream_line_url(REPOSITORY, COMMIT, PATH, line)


@pytest.mark.parametrize("repository", BAD_REPOSITORIES)
def test_upstream_line_url_refuses_a_bad_repository(repository: str) -> None:
    with pytest.raises(ValueError):
        upstream_line_url(repository, COMMIT, PATH, 1)


@pytest.mark.parametrize("commit", BAD_COMMITS)
def test_upstream_line_url_refuses_a_bad_commit(commit: str) -> None:
    with pytest.raises(ValueError):
        upstream_line_url(REPOSITORY, commit, PATH, 1)


@pytest.mark.parametrize("path", BAD_PATHS)
def test_upstream_line_url_refuses_a_bad_path(path: str) -> None:
    with pytest.raises(ValueError):
        upstream_line_url(REPOSITORY, COMMIT, path, 1)


@pytest.mark.parametrize("line", [1, 9, 10, 148, 123456789])
def test_split_upstream_line_url_reverses_the_builder(line: int) -> None:
    url = upstream_line_url(REPOSITORY, COMMIT, PATH, line)
    assert split_upstream_line_url(url) == (REPOSITORY, COMMIT, PATH, line)


@pytest.mark.parametrize("url", BAD_LINE_URLS)
def test_split_upstream_line_url_refuses_other_addresses(url: str) -> None:
    with pytest.raises(ValueError):
        split_upstream_line_url(url)


# --- UpstreamSource ------------------------------------------------------------------------


def _source(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "repository": REPOSITORY,
        "path": PATH,
        "tag": "v5.1.0",
        "commit": COMMIT,
    }
    payload.update(overrides)
    return payload


def test_upstream_source_builds_line_addresses() -> None:
    source = UpstreamSource.model_validate(_source())
    assert source.package == "OpenZeppelin/openzeppelin-contracts"
    assert source.line_url(148) == LINE_URL
    with pytest.raises(ValueError, match="line number"):
        source.line_url(0)


def test_upstream_source_round_trips_through_json() -> None:
    source = UpstreamSource.model_validate(_source(tag="@eth-optimism/contracts-bedrock@0.17.3"))
    assert UpstreamSource.model_validate_json(source.model_dump_json()) == source


@pytest.mark.parametrize("field", ["repository", "path", "tag", "commit"])
def test_upstream_source_requires_every_field(field: str) -> None:
    payload = _source()
    del payload[field]
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(payload)


@pytest.mark.parametrize("field", ["repository", "path", "tag", "commit"])
@pytest.mark.parametrize("value", [None, 1, ["x"], ""])
def test_upstream_source_refuses_missing_or_mistyped_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(_source(**{field: value}))


def test_upstream_source_refuses_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(_source(branch="main"))


@pytest.mark.parametrize("repository", BAD_REPOSITORIES)
def test_upstream_source_refuses_a_bad_repository(repository: str) -> None:
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(_source(repository=repository))


@pytest.mark.parametrize("commit", BAD_COMMITS)
def test_upstream_source_refuses_a_bad_commit(commit: str) -> None:
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(_source(commit=commit))


@pytest.mark.parametrize("path", BAD_PATHS)
def test_upstream_source_refuses_a_bad_path(path: str) -> None:
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(_source(path=path))


@pytest.mark.parametrize("tag", ["v5.1.0", "contracts-v2.0.0", "@a/b@1.2.3", "a" * MAX_TAG_CHARS])
def test_upstream_source_accepts_plain_tags(tag: str) -> None:
    assert UpstreamSource.model_validate(_source(tag=tag)).tag == tag


@pytest.mark.parametrize(
    "tag", ["", " ", "v1 0", "<b>v1</b>", "v1\n", 'v"1', "a" * (MAX_TAG_CHARS + 1)]
)
def test_upstream_source_refuses_other_tags(tag: str) -> None:
    with pytest.raises(ValidationError):
        UpstreamSource.model_validate(_source(tag=tag))


# --- Summary models ------------------------------------------------------------------------


def _row(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "package": "a/b",
        "repository": "https://github.com/a/b",
        "source_count": 3,
        "sources_without_named_sinks": 1,
        "finding_count": 4,
        "findings_by_kind": {"ECRECOVER": 3, "P256": 1},
    }
    payload.update(overrides)
    return payload


def test_kind_total_holds_a_kind_that_was_found() -> None:
    total = KindTotal(kind=PrimitiveType.P256, title="P-256", finding_count=1)
    assert KindTotal.model_validate_json(total.model_dump_json()) == total


@pytest.mark.parametrize(
    "overrides",
    [
        {"finding_count": 0},
        {"finding_count": -1},
        {"finding_count": None},
        {"finding_count": "many"},
        {"title": ""},
        {"title": "   "},
        {"title": None},
        {"kind": "SHA3"},
        {"kind": None},
        {"extra": 1},
    ],
)
def test_kind_total_refuses_bad_values(overrides: dict[str, object]) -> None:
    payload: dict[str, object] = {"kind": "P256", "title": "P-256", "finding_count": 1}
    payload.update(overrides)
    with pytest.raises(ValidationError):
        KindTotal.model_validate(payload)


def test_package_row_round_trips_through_json() -> None:
    row = PackageRow.model_validate(_row())
    assert PackageRow.model_validate_json(row.model_dump_json()) == row
    assert list(row.findings_by_kind) == [PrimitiveType.ECRECOVER, PrimitiveType.P256]


def test_package_row_may_hold_no_findings_and_omit_the_kinds() -> None:
    payload = _row(finding_count=0, sources_without_named_sinks=3)
    del payload["findings_by_kind"]
    row = PackageRow.model_validate(payload)
    assert row.findings_by_kind == {}
    assert row.repository == "https://github.com/a/b"


def test_package_row_without_a_repository_is_the_local_row() -> None:
    payload = _row(package=LOCAL_PACKAGE)
    del payload["repository"]
    assert PackageRow.model_validate(payload).repository is None
    assert PackageRow.model_validate(_row(package=LOCAL_PACKAGE, repository=None)).package == (
        LOCAL_PACKAGE
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"repository": None},
        {"package": LOCAL_PACKAGE},
        {"package": "a/c"},
        {"package": ""},
        {"repository": "https://evil.example/a/b"},
        {"repository": "javascript:alert(1)"},
        {"source_count": 0},
        {"source_count": 0, "sources_without_named_sinks": 0},
        {"source_count": -1},
        {"source_count": None},
        {"sources_without_named_sinks": -1},
        {"sources_without_named_sinks": 4},
        {"finding_count": -1},
        {"finding_count": 3},
        {"finding_count": 5},
        {"findings_by_kind": {"ECRECOVER": 4, "P256": 0}},
        {"findings_by_kind": {"ECRECOVER": 5, "P256": -1}},
        {"findings_by_kind": {"ECRECOVER": 3, "SHA3": 1}},
        {"findings_by_kind": {"ECRECOVER": "x", "P256": 1}},
        {"findings_by_kind": [["ECRECOVER", 4]]},
        {"stars": 10},
    ],
)
def test_package_row_refuses_counts_that_disagree(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        PackageRow.model_validate(_row(**overrides))


def _summary(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "kinds": [
            {"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 5},
            {"kind": "P256", "title": "P-256", "finding_count": 1},
        ],
        "packages": [
            _row(),
            _row(
                package=LOCAL_PACKAGE,
                repository=None,
                source_count=1,
                sources_without_named_sinks=0,
                finding_count=2,
                findings_by_kind={"ECRECOVER": 2},
            ),
        ],
    }
    payload.update(overrides)
    return payload


def test_package_summary_totals_its_rows() -> None:
    summary = PackageSummary.model_validate(_summary())
    assert summary.source_count == 4
    assert summary.finding_count == 6
    assert summary.sources_without_named_sinks == 1
    assert PackageSummary.model_validate_json(summary.model_dump_json()) == summary


def test_package_summary_may_be_empty() -> None:
    summary = PackageSummary()
    assert (summary.kinds, summary.packages) == ([], [])
    assert (summary.source_count, summary.finding_count) == (0, 0)
    assert PackageSummary.model_validate({}) == summary


@pytest.mark.parametrize(
    "overrides",
    [
        {"kinds": [{"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 5}]},
        {
            "kinds": [
                {"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 5},
                {"kind": "P256", "title": "P-256", "finding_count": 1},
                {"kind": "RSA", "title": "RSA", "finding_count": 1},
            ]
        },
        {
            "kinds": [
                {"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 5},
                {"kind": "P256", "title": "P-256", "finding_count": 1},
                {"kind": "P256", "title": "P-256", "finding_count": 1},
            ]
        },
        {
            "kinds": [
                {"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 4},
                {"kind": "P256", "title": "P-256", "finding_count": 1},
            ]
        },
        {
            "kinds": [
                {"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 5},
                {"kind": "P256", "title": "P-256", "finding_count": 2},
            ]
        },
        {"packages": [_row(), _row()]},
        # The same package twice, with column totals that would otherwise agree.
        {
            "kinds": [
                {"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 6},
                {"kind": "P256", "title": "P-256", "finding_count": 2},
            ],
            "packages": [_row(), _row()],
        },
        {"packages": []},
        {"total": 6},
    ],
)
def test_package_summary_refuses_totals_that_disagree(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        PackageSummary.model_validate(_summary(**overrides))


# --- Index models --------------------------------------------------------------------------


def _finding(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "finding_id": f"demo:{COMMIT}:ECDSA.sol:148:ecrecover",
        "corpus_id": "demo",
        "revision": COMMIT,
        "file_path": "ECDSA.sol",
        "line_number": 148,
        "primitive_type": "ECRECOVER",
        "matched_pattern": "ecrecover",
        "sink_line": "ecrecover(hash, v, r, s);",
        "context_window": "ecrecover(hash, v, r, s);",
    }
    payload.update(overrides)
    return payload


def _entry(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "corpus_id": "demo",
        "source_identity": "Demo",
        "revision": COMMIT,
        "status": "ok",
        "findings": [_finding(upstream_url=LINE_URL)],
        "file_count": 1,
        "scanned_revision": COMMIT,
        "upstream": _source(),
    }
    payload.update(overrides)
    return payload


def test_finding_has_no_upstream_address_unless_one_is_given() -> None:
    assert IndexedFinding.model_validate(_finding()).upstream_url is None
    assert IndexedFinding.model_validate(_finding(upstream_url=None)).upstream_url is None
    linked = IndexedFinding.model_validate(_finding(upstream_url=LINE_URL))
    assert linked.upstream_url == LINE_URL
    assert IndexedFinding.model_validate_json(linked.model_dump_json()) == linked


@pytest.mark.parametrize("url", [*BAD_LINE_URLS, 1, ["x"]])
def test_finding_refuses_an_address_that_is_not_an_upstream_line(url: object) -> None:
    with pytest.raises(ValidationError):
        IndexedFinding.model_validate(_finding(upstream_url=url))


def test_entry_with_an_upstream_file_round_trips() -> None:
    entry = CorpusEntryResult.model_validate(_entry())
    assert entry.upstream is not None and entry.upstream.commit == COMMIT
    assert CorpusEntryResult.model_validate_json(entry.model_dump_json()) == entry


def test_entry_without_an_upstream_file_has_unlinked_findings() -> None:
    payload = _entry(findings=[_finding()])
    del payload["upstream"]
    entry = CorpusEntryResult.model_validate(payload)
    assert entry.upstream is None
    assert entry.findings[0].upstream_url is None


@pytest.mark.parametrize(
    "overrides",
    [
        # A link with no upstream file to point into.
        {"upstream": None},
        # An upstream file, and a finding that does not link to it.
        {"findings": [_finding()]},
        # A link to another line, commit, path or repository.
        {"findings": [_finding(upstream_url=LINE_URL[:-3] + "149")]},
        {"findings": [_finding(upstream_url=LINE_URL.replace(COMMIT, OTHER_COMMIT))]},
        {"findings": [_finding(upstream_url=LINE_URL.replace("ECDSA.sol", "P256.sol"))]},
        {"findings": [_finding(upstream_url=LINE_URL.replace("OpenZeppelin", "attacker"))]},
        {"upstream": _source(commit=OTHER_COMMIT)},
        {"upstream": _source(repository="https://evil.example/a/b")},
        {"upstream": "https://github.com/a/b"},
    ],
)
def test_entry_refuses_links_that_are_not_into_its_upstream_file(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        CorpusEntryResult.model_validate(_entry(**overrides))


def _index_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "entries": [_entry()],
        "packages": {
            "kinds": [{"kind": "ECRECOVER", "title": "ecrecover", "finding_count": 1}],
            "packages": [
                {
                    "package": "OpenZeppelin/openzeppelin-contracts",
                    "repository": REPOSITORY,
                    "source_count": 1,
                    "sources_without_named_sinks": 0,
                    "finding_count": 1,
                    "findings_by_kind": {"ECRECOVER": 1},
                }
            ],
        },
    }
    payload.update(overrides)
    return payload


def test_index_with_packages_round_trips() -> None:
    index = FindingsIndex.model_validate(_index_payload())
    assert index.packages is not None
    assert FindingsIndex.model_validate_json(index.model_dump_json()) == index


def test_index_packages_are_optional() -> None:
    payload = _index_payload()
    del payload["packages"]
    assert FindingsIndex.model_validate(payload).packages is None
    assert FindingsIndex.model_validate(_index_payload(packages=None)).packages is None
    assert FindingsIndex().packages is None


def test_index_refuses_packages_that_miss_an_entry() -> None:
    second = _entry(corpus_id="other", findings=[], upstream=None)
    with pytest.raises(ValidationError, match="every entry once"):
        FindingsIndex.model_validate(_index_payload(entries=[_entry(), second]))


def test_index_refuses_packages_that_miss_a_finding() -> None:
    two = _entry(
        findings=[
            _finding(upstream_url=LINE_URL),
            _finding(
                finding_id="demo:2",
                line_number=149,
                upstream_url=LINE_URL[:-3] + "149",
            ),
        ]
    )
    with pytest.raises(ValidationError, match="every finding once"):
        FindingsIndex.model_validate(_index_payload(entries=[two]))


def test_index_refuses_unknown_fields_beside_packages() -> None:
    with pytest.raises(ValidationError):
        FindingsIndex.model_validate(_index_payload(repositories=[]))


def test_index_written_before_upstream_links_still_loads(tmp_path: Path) -> None:
    payload = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    del payload["packages"]
    for entry in payload["entries"]:
        del entry["upstream"]
        for finding in entry["findings"]:
            del finding["upstream_url"]
    path = tmp_path / "older.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    older = load_findings_index(path)
    assert older.packages is None
    assert all(entry.upstream is None for entry in older.entries)
    assert older.summary == _published().summary
    assert older == scan_corpus(TRACKED)


def test_stored_index_with_a_tampered_link_does_not_load(tmp_path: Path) -> None:
    payload = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    payload["entries"][0]["findings"][0]["upstream_url"] = "javascript:alert(1)"
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(CorpusError, match="invalid findings index"):
        load_findings_index(path)


# --- Building the links and the summary ----------------------------------------------------


def test_kind_titles_cover_every_kind_in_catalogue_order() -> None:
    titles = kind_titles()
    assert set(titles) == set(PrimitiveType)
    catalogue = [entry.kind for group in build_sink_catalog().groups for entry in group.kinds]
    assert list(titles) == catalogue
    assert all(title.strip() for title in titles.values())


def _pin(**overrides: object) -> UpstreamPin:
    payload: dict[str, object] = {
        "corpus_id": "demo",
        "pinned": True,
        "reason": "upstream source",
        "local_path": f"sources/demo/{COMMIT}/ECDSA.sol",
        "upstream_path": PATH,
        "tag": "v5.1.0",
        "commit": COMMIT,
        "sha256": "0" * 64,
    }
    payload.update(overrides)
    return UpstreamPin.model_validate(payload)


def _unpinned() -> UpstreamPin:
    return UpstreamPin(
        corpus_id="demo", pinned=False, reason="local fixture", local_path="Demo.sol"
    )


def test_upstream_source_comes_from_the_manifest_and_the_pin() -> None:
    source = upstream_source(REPOSITORY, _pin())
    assert source == UpstreamSource.model_validate(_source())


def test_unpinned_entry_has_no_upstream_source() -> None:
    assert upstream_source(REPOSITORY, _unpinned()) is None
    # The repository is not looked at when there is no upstream file.
    assert upstream_source("not an address", _unpinned()) is None


@pytest.mark.parametrize("repository", BAD_REPOSITORIES)
def test_upstream_source_refuses_a_repository_that_is_not_on_github(repository: str) -> None:
    with pytest.raises(CorpusError, match="demo has no usable upstream location"):
        upstream_source(repository, _pin())


@pytest.mark.parametrize(
    "overrides",
    [{"upstream_path": "../ECDSA.sol"}, {"upstream_path": "/ECDSA.sol"}, {"tag": "<b>"}],
)
def test_upstream_source_refuses_a_pin_with_an_unusable_path_or_tag(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(CorpusError, match="no usable upstream location"):
        upstream_source(REPOSITORY, _pin(**overrides))


def _scanned() -> tuple[FindingsIndex, Any, Any]:
    manifest = load_corpus_manifest(TRACKED)
    return scan_corpus(manifest, manifest_dir=TRACKED.parent), manifest, load_upstream_pins(PINS)


def test_attach_upstream_links_every_finding_in_a_pinned_file() -> None:
    scanned, manifest, pins = _scanned()
    before = scanned.model_dump_json()
    linked = attach_upstream(scanned, manifest, pins)
    assert scanned.model_dump_json() == before, "the scanned index is left as it was"
    assert linked.summary == scanned.summary
    assert linked.packages is None
    pins_by_id = {pin.corpus_id: pin for pin in pins.pins}
    repositories = {entry.corpus_id: entry.public_location for entry in manifest.entries}
    assert [entry.corpus_id for entry in linked.entries] == [e.corpus_id for e in scanned.entries]
    for entry in linked.entries:
        pin = pins_by_id[entry.corpus_id]
        if not pin.pinned:
            assert entry.upstream is None
            assert all(finding.upstream_url is None for finding in entry.findings)
            continue
        assert entry.upstream is not None
        assert entry.upstream.model_dump() == {
            "repository": repositories[entry.corpus_id],
            "path": pin.upstream_path,
            "tag": pin.tag,
            "commit": pin.commit,
        }
        for finding in entry.findings:
            assert finding.upstream_url == (
                f"{repositories[entry.corpus_id]}/blob/{pin.commit}/{pin.upstream_path}"
                f"#L{finding.line_number}"
            )


def test_attach_upstream_changes_nothing_but_the_links() -> None:
    scanned, manifest, pins = _scanned()
    linked = attach_upstream(scanned, manifest, pins)
    stripped = linked.model_dump()
    for entry in stripped["entries"]:
        entry["upstream"] = None
        for finding in entry["findings"]:
            finding["upstream_url"] = None
    assert stripped == scanned.model_dump()


def test_attach_upstream_stops_when_an_entry_has_no_pin() -> None:
    scanned, manifest, pins = _scanned()
    fewer = pins.model_copy(
        update={"pins": [pin for pin in pins.pins if pin.corpus_id != "chainlink-vrf"]}
    )
    with pytest.raises(CorpusError, match="chainlink-vrf has no manifest entry or pin record"):
        attach_upstream(scanned, manifest, fewer)


def test_attach_upstream_stops_when_an_entry_is_not_in_the_manifest() -> None:
    scanned, manifest, pins = _scanned()
    fewer = manifest.model_copy(
        update={"entries": [e for e in manifest.entries if e.corpus_id != "solady-p256"]}
    )
    with pytest.raises(CorpusError, match="solady-p256 has no manifest entry or pin record"):
        attach_upstream(scanned, fewer, pins)


def test_attach_upstream_stops_when_the_scan_is_of_another_revision() -> None:
    scanned, manifest, pins = _scanned()
    moved = [
        pin.model_copy(update={"commit": OTHER_COMMIT}) if pin.corpus_id == "solady-p256" else pin
        for pin in pins.pins
    ]
    with pytest.raises(CorpusError, match="solady-p256 was scanned at a revision other than"):
        attach_upstream(scanned, manifest, pins.model_copy(update={"pins": moved}))


def test_attach_upstream_stops_when_a_finding_is_in_another_file() -> None:
    scanned, manifest, pins = _scanned()
    renamed = [
        pin.model_copy(update={"local_path": pin.local_path.replace("P256.sol", "Other.sol")})
        if pin.corpus_id == "solady-p256"
        else pin
        for pin in pins.pins
    ]
    with pytest.raises(CorpusError, match="is not in the pinned file Other.sol"):
        attach_upstream(scanned, manifest, pins.model_copy(update={"pins": renamed}))


def test_attach_upstream_stops_when_the_public_location_is_not_a_github_repository() -> None:
    scanned, manifest, pins = _scanned()
    entries = [
        entry.model_copy(update={"public_location": "https://evil.example/a/b"})
        if entry.corpus_id == "solady-p256"
        else entry
        for entry in manifest.entries
    ]
    with pytest.raises(CorpusError, match="solady-p256 has no usable upstream location"):
        attach_upstream(scanned, manifest.model_copy(update={"entries": entries}), pins)


def _result(
    corpus_id: str,
    kinds: list[str],
    *,
    repository: str | None,
    status: str = "ok",
) -> CorpusEntryResult:
    upstream = None if repository is None else _source(repository=repository)
    findings = []
    for number, kind in enumerate(kinds, start=1):
        url = None if repository is None else f"{repository}/blob/{COMMIT}/{PATH}#L{number}"
        findings.append(
            _finding(
                finding_id=f"{corpus_id}:{number}",
                corpus_id=corpus_id,
                line_number=number,
                primitive_type=kind,
                upstream_url=url,
            )
        )
    return CorpusEntryResult.model_validate(
        _entry(corpus_id=corpus_id, findings=findings, upstream=upstream, status=status)
    )


def test_summarise_packages_counts_by_repository_and_kind() -> None:
    summary = summarise_packages(
        [
            _result("local-a", ["BN254_PRECOMPILE"] * 5, repository=None),
            _result("z-one", ["P256", "ECRECOVER"], repository="https://github.com/a/z"),
            _result("b-one", ["PERMIT2", "ECRECOVER"], repository="https://github.com/B/b"),
            _result("a-one", ["ECRECOVER", "ECRECOVER"], repository="https://github.com/a/a"),
            _result("a-two", [], repository="https://github.com/a/a"),
            _result("a-three", ["P256"], repository="https://github.com/a/a"),
            _result("c-one", [], repository="https://github.com/c/c"),
            _result("c-failed", [], repository="https://github.com/c/c", status="failed"),
        ]
    )
    # Most findings first, then by name without regard to case; the local row is last.
    assert [row.package for row in summary.packages] == ["a/a", "a/z", "B/b", "c/c", LOCAL_PACKAGE]
    first, second, third, fourth, local = summary.packages
    assert (first.source_count, first.sources_without_named_sinks, first.finding_count) == (3, 1, 3)
    assert first.findings_by_kind == {PrimitiveType.ECRECOVER: 2, PrimitiveType.P256: 1}
    assert first.repository == "https://github.com/a/a"
    assert second.findings_by_kind == {PrimitiveType.ECRECOVER: 1, PrimitiveType.P256: 1}
    assert third.findings_by_kind == {PrimitiveType.ECRECOVER: 1, PrimitiveType.PERMIT2: 1}
    # A failed scan is a source, but it is not one that was found to hold no sink.
    assert (fourth.source_count, fourth.sources_without_named_sinks, fourth.finding_count) == (
        2,
        1,
        0,
    )
    assert fourth.findings_by_kind == {}
    assert (local.repository, local.source_count, local.finding_count) == (None, 1, 5)
    # Only the kinds that were found, in catalogue order.
    assert [(total.kind.value, total.finding_count) for total in summary.kinds] == [
        ("ECRECOVER", 4),
        ("P256", 2),
        ("BN254_PRECOMPILE", 5),
        ("PERMIT2", 1),
    ]
    titles = kind_titles()
    assert all(total.title == titles[total.kind] for total in summary.kinds)
    assert (summary.source_count, summary.finding_count) == (8, 12)


def test_summarise_packages_of_nothing_is_empty() -> None:
    assert summarise_packages([]) == PackageSummary()


def test_summarise_packages_lists_kinds_in_catalogue_order_within_a_row() -> None:
    summary = summarise_packages(
        [_result("a", ["PERMIT2", "P256", "ECRECOVER"], repository="https://github.com/a/a")]
    )
    assert list(summary.packages[0].findings_by_kind) == [
        PrimitiveType.ECRECOVER,
        PrimitiveType.P256,
        PrimitiveType.PERMIT2,
    ]


def test_with_packages_fills_in_the_summary_and_keeps_the_rest() -> None:
    scanned, manifest, pins = _scanned()
    linked = attach_upstream(scanned, manifest, pins)
    full = with_packages(linked)
    assert full.entries == linked.entries
    assert full.summary == linked.summary
    assert full.packages == summarise_packages(linked.entries)
    assert linked.packages is None


# --- The published index -------------------------------------------------------------------


def test_published_index_links_every_finding_in_a_public_file() -> None:
    published = _published()
    pins = {pin.corpus_id: pin for pin in load_upstream_pins(PINS).pins}
    manifest = {entry.corpus_id: entry for entry in load_corpus_manifest(TRACKED).entries}
    linked = 0
    for entry in published.entries:
        pin = pins[entry.corpus_id]
        if not pin.pinned:
            assert entry.upstream is None
            assert all(finding.upstream_url is None for finding in entry.findings)
            continue
        assert entry.upstream is not None
        assert entry.upstream.repository == manifest[entry.corpus_id].public_location
        assert (entry.upstream.path, entry.upstream.tag, entry.upstream.commit) == (
            pin.upstream_path,
            pin.tag,
            pin.commit,
        )
        assert Path(entry.upstream.path).name == Path(pin.local_path).name
        for finding in entry.findings:
            assert finding.upstream_url is not None
            assert split_upstream_line_url(finding.upstream_url) == (
                entry.upstream.repository,
                entry.revision,
                entry.upstream.path,
                finding.line_number,
            )
            linked += 1
    unlinked = [e.corpus_id for e in published.entries if e.upstream is None]
    assert unlinked == ["groth16-pairing-verifier"]
    assert linked == 42
    assert linked + 3 == published.summary.finding_count


def test_published_links_point_at_the_line_the_vendored_file_holds() -> None:
    """The vendored copy has the pinned SHA-256, so its lines are the upstream lines."""
    published = _published()
    manifest = {entry.corpus_id: entry for entry in load_corpus_manifest(TRACKED).entries}
    for entry in published.entries:
        if entry.upstream is None:
            continue
        vendored = (TRACKED.parent / manifest[entry.corpus_id].local_path).read_text("utf-8")
        lines = vendored.splitlines()
        for finding in entry.findings:
            assert lines[finding.line_number - 1] == finding.sink_line


def test_published_package_summary_matches_the_entries() -> None:
    published = _published()
    summary = published.packages
    assert summary is not None
    assert summary == summarise_packages(published.entries)
    assert summary.source_count == published.summary.tracked_repositories == 31
    assert summary.finding_count == published.summary.finding_count == 45
    assert (
        summary.sources_without_named_sinks
        == published.summary.repositories_without_named_sinks
        == 5
    )
    found = {finding.primitive_type for e in published.entries for finding in e.findings}
    assert {total.kind for total in summary.kinds} == found
    assert sum(total.finding_count for total in summary.kinds) == 45
    order = list(kind_titles())
    positions = [order.index(total.kind) for total in summary.kinds]
    assert positions == sorted(positions)


def test_published_package_rows_are_the_tracked_repositories() -> None:
    summary = _published().packages
    assert summary is not None
    rows = {row.package: row for row in summary.packages}
    assert summary.packages[-1].package == LOCAL_PACKAGE
    assert summary.packages[-1].repository is None
    pins = {pin.corpus_id: pin for pin in load_upstream_pins(PINS).pins}
    public = {
        entry.public_location
        for entry in load_corpus_manifest(TRACKED).entries
        if pins[entry.corpus_id].pinned
    }
    assert {row.repository for row in summary.packages[:-1]} == public
    counts = [row.finding_count for row in summary.packages[:-1]]
    assert counts == sorted(counts, reverse=True)
    openzeppelin = rows["OpenZeppelin/openzeppelin-contracts"]
    assert (openzeppelin.source_count, openzeppelin.finding_count) == (8, 12)
    assert openzeppelin.findings_by_kind[PrimitiveType.P256] == 6
    assert rows[LOCAL_PACKAGE].findings_by_kind == {PrimitiveType.BN254_PRECOMPILE: 3}


def _copy_corpus(tmp_path: Path) -> Path:
    corpus = tmp_path / "corpus"
    shutil.copytree(REPO_ROOT / "corpus", corpus)
    golden = tmp_path / "evals" / "golden_dataset"
    golden.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "evals" / "golden_dataset" / "Groth16Verifier.sol", golden)
    return corpus


def test_publish_command_reports_the_linked_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    corpus = _copy_corpus(tmp_path)
    output = tmp_path / "index.json"
    arguments = ["--manifest", str(corpus / "tracked_manifest.json")]
    arguments += ["--pins", str(corpus / "upstream_pins.json"), "--output", str(output)]
    assert main(arguments) == 0
    assert "42 findings link to their upstream line" in capsys.readouterr().out
    assert output.read_text(encoding="utf-8") == INDEX_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example/OpenZeppelin/openzeppelin-contracts",
        "https://github.com/OpenZeppelin/openzeppelin-contracts/",
        "javascript:alert(1)",
    ],
)
def test_publish_command_stops_at_a_location_that_cannot_be_linked(
    tmp_path: Path, location: str
) -> None:
    corpus = _copy_corpus(tmp_path)
    manifest_path = corpus / "tracked_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["entries"][0]["public_location"] = location
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    output = tmp_path / "index.json"
    with pytest.raises(CorpusError, match="no usable upstream location"):
        main(
            [
                "--manifest",
                str(manifest_path),
                "--pins",
                str(corpus / "upstream_pins.json"),
                "--output",
                str(output),
            ]
        )
    assert not output.exists()


def test_fresh_build_has_links_and_packages() -> None:
    fresh = build_published_index()
    assert fresh.packages is not None
    assert fresh == _published(), "run: python -m corpus.publish"


# --- The page applies the same rule --------------------------------------------------------


def _page_pattern(name: str) -> re.Pattern[str]:
    """The regular expression the Findings page tests an address with, as Python reads it."""
    text = PAGE_SCRIPT.read_text(encoding="utf-8")
    found = re.search(rf"const {name} =\s*/\^(.+)\$/;", text)
    assert found is not None, f"{name} is not in index.js"
    return re.compile(found.group(1).replace("\\/", "/"))


def _python_accepts_repository(value: str) -> bool:
    try:
        repository_package(value)
    except ValueError:
        return False
    return True


def _python_accepts_line_url(value: str) -> bool:
    try:
        split_upstream_line_url(value)
    except ValueError:
        return False
    return True


GOOD_REPOSITORIES = [
    REPOSITORY,
    "https://github.com/a/b",
    "https://github.com/a-b/c.d_e-f",
    "https://github.com/a/.github",
    "https://github.com/a/b.gitx",
    "https://github.com/a/...",
]
GOOD_LINE_URLS = [
    LINE_URL,
    f"https://github.com/a/b/blob/{COMMIT}/x.sol#L1",
    f"https://github.com/a/b/blob/{COMMIT}/.github/x.sol#L10",
    f"https://github.com/a/b/blob/{COMMIT}/a/@scope/b+c/...sol#L99",
    f"https://github.com/a/.github/blob/{COMMIT}/x.sol#L1",
]
EXTRA_BAD_LINE_URLS = [
    f"https://github.com/a/../blob/{COMMIT}/x.sol#L1",
    f"https://github.com/a/./blob/{COMMIT}/x.sol#L1",
    f"https://github.com/a/b.git/blob/{COMMIT}/x.sol#L1",
    f"https://github.com/a/b/blob/{COMMIT}/a/./x.sol#L1",
    f"https://github.com/a/b/blob/{COMMIT}/a/..#L1",
    f"https://github.com/a/b/blob/{COMMIT}/..#L1",
    f"https://github.com/a/b/blob/{COMMIT}/.#L1",
    f"https://github.com/-a/b/blob/{COMMIT}/x.sol#L1",
]


@pytest.mark.parametrize("repository", [*GOOD_REPOSITORIES, *BAD_REPOSITORIES, *BAD_LINE_URLS])
def test_page_links_a_repository_exactly_when_the_index_would(repository: str) -> None:
    page = _page_pattern("REPOSITORY_PATTERN").fullmatch(repository) is not None
    assert page == _python_accepts_repository(repository)


@pytest.mark.parametrize(
    "url", [*GOOD_LINE_URLS, *BAD_LINE_URLS, *EXTRA_BAD_LINE_URLS, *BAD_REPOSITORIES]
)
def test_page_links_a_line_exactly_when_the_index_would(url: str) -> None:
    page = _page_pattern("LINE_URL_PATTERN").fullmatch(url) is not None
    assert page == _python_accepts_line_url(url)


@pytest.mark.parametrize("url", GOOD_LINE_URLS)
def test_good_line_addresses_are_accepted(url: str) -> None:
    assert _python_accepts_line_url(url)


@pytest.mark.parametrize("url", EXTRA_BAD_LINE_URLS)
def test_dot_names_and_git_suffixes_are_refused_in_a_line_address(url: str) -> None:
    assert not _python_accepts_line_url(url)


@pytest.mark.parametrize("repository", GOOD_REPOSITORIES)
def test_good_repositories_are_accepted(repository: str) -> None:
    assert _python_accepts_repository(repository)


def test_page_would_link_every_published_address() -> None:
    published = _published()
    line = _page_pattern("LINE_URL_PATTERN")
    repository = _page_pattern("REPOSITORY_PATTERN")
    urls = [f.upstream_url for e in published.entries for f in e.findings if f.upstream_url]
    assert len(urls) == 42
    assert all(line.fullmatch(url) for url in urls)
    assert published.packages is not None
    linked = [row.repository for row in published.packages.packages if row.repository]
    assert len(linked) == 9
    assert all(repository.fullmatch(url) for url in linked)
