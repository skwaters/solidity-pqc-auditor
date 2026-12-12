"""Every copied Solidity file and served font is attributed, with its licence text kept."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from pipeline import third_party_notices
from pipeline.third_party_notices import (
    BENCHMARK_DIRS,
    COPYLEFT_IDS,
    DEFAULT_OUTPUT,
    FONT_DIR,
    HELDOUT_DIR,
    LICENCE_DIR,
    ROOT,
    UNTOUCHED_DIR,
    VENDORED_DIRS,
    Inventory,
    LicenceFile,
    LicenceManifest,
    StandardLicence,
    ThirdPartyError,
    UpstreamLicences,
    VendoredFile,
    WebFont,
    benchmark_files,
    build_inventory,
    build_notices,
    check_fonts,
    check_licence_texts,
    corpus_files,
    header_licence,
    heldout_files,
    load_licence_manifest,
    main,
    normalise_licence,
    render_notices,
    required_standard_ids,
)

COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
THIRD_COMMIT = "d" * 40
SHA256 = "c" * 64


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _file_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"path": f"owner__repo/{COMMIT}/LICENSE", "sha256": SHA256}
    payload.update(overrides)
    return payload


def _upstream_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "repository": "github.com/owner/repo",
        "commit": COMMIT,
        "files": [_file_payload()],
    }
    payload.update(overrides)
    return payload


def _standard_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"spdx_id": "MIT", "path": "spdx/MIT.txt", "sha256": SHA256}
    payload.update(overrides)
    return payload


def _manifest_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "spdx_list_version": "v1",
        "standard": [_standard_payload()],
        "upstreams": [_upstream_payload()],
    }
    payload.update(overrides)
    return payload


# --- Licence manifest contract -----------------------------------------------------


def test_licence_file_accepts_a_valid_payload() -> None:
    item = LicenceFile.model_validate(_file_payload())
    assert item.path == f"owner__repo/{COMMIT}/LICENSE"
    assert item.sha256 == SHA256


@pytest.mark.parametrize(
    "overrides",
    [
        {"path": ""},
        {"path": "   "},
        {"path": None},
        {"path": "/etc/passwd"},
        {"path": "../LICENSE"},
        {"path": "owner__repo/../../LICENSE"},
        {"sha256": ""},
        {"sha256": None},
        {"sha256": "c" * 63},
        {"sha256": "C" * 64},
        {"sha256": "z" * 64},
    ],
)
def test_licence_file_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        LicenceFile.model_validate(_file_payload(**overrides))


@pytest.mark.parametrize("model", [LicenceFile, StandardLicence, UpstreamLicences, LicenceManifest])
def test_manifest_models_reject_unknown_fields(model: type) -> None:
    payloads: dict[type, dict[str, Any]] = {
        LicenceFile: _file_payload(),
        StandardLicence: _standard_payload(),
        UpstreamLicences: _upstream_payload(),
        LicenceManifest: _manifest_payload(),
    }
    with pytest.raises(ValidationError):
        model.model_validate({**payloads[model], "extra": 1})


@pytest.mark.parametrize("field_name", ["path", "sha256"])
def test_licence_file_requires_every_field(field_name: str) -> None:
    payload = _file_payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        LicenceFile.model_validate(payload)


def test_upstream_accepts_a_valid_payload_and_defaults() -> None:
    upstream = UpstreamLicences.model_validate(_upstream_payload())
    assert upstream.note is None
    assert upstream.key == ("github.com/owner/repo", COMMIT)
    bare = UpstreamLicences.model_validate(
        {"repository": "github.com/Owner/Repo", "commit": COMMIT}
    )
    assert bare.files == []
    assert bare.key == ("github.com/owner/repo", COMMIT)


def test_upstream_keeps_a_note() -> None:
    upstream = UpstreamLicences.model_validate(_upstream_payload(note="Differs."))
    assert upstream.note == "Differs."


@pytest.mark.parametrize(
    "overrides",
    [
        {"repository": ""},
        {"repository": None},
        {"repository": "owner/repo"},
        {"repository": "github.com/owner"},
        {"repository": "github.com/owner/repo/extra"},
        {"repository": "https://github.com/owner/repo"},
        {"repository": "gitlab.com/owner/repo"},
        {"repository": "github.com/owner/re po"},
        {"commit": ""},
        {"commit": None},
        {"commit": "a" * 39},
        {"commit": "a" * 41},
        {"commit": "A" * 40},
        {"commit": "v1.0.0"},
        {"note": ""},
        {"note": "   "},
        {"note": 3},
        {"files": None},
        {"files": [_file_payload(), _file_payload()]},
        {"files": [{"path": "x"}]},
    ],
)
def test_upstream_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        UpstreamLicences.model_validate(_upstream_payload(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"spdx_id": ""},
        {"spdx_id": "  "},
        {"spdx_id": None},
        {"path": "../MIT.txt"},
        {"path": "/MIT.txt"},
        {"path": ""},
        {"sha256": "nope"},
    ],
)
def test_standard_licence_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        StandardLicence.model_validate(_standard_payload(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"spdx_list_version": ""},
        {"spdx_list_version": None},
        {"standard": []},
        {"upstreams": []},
        {"standard": None},
        {"standard": [_standard_payload(), _standard_payload(path="spdx/Other.txt")]},
        {"standard": [_standard_payload(), _standard_payload(spdx_id="Apache-2.0")]},
        {"upstreams": [_upstream_payload(), _upstream_payload(files=[])]},
        {
            "upstreams": [
                _upstream_payload(),
                _upstream_payload(repository="github.com/OWNER/REPO", files=[]),
            ]
        },
        {
            "upstreams": [
                _upstream_payload(),
                _upstream_payload(commit=OTHER_COMMIT),
            ]
        },
        {"standard": [_standard_payload(path=f"owner__repo/{COMMIT}/LICENSE")]},
    ],
)
def test_manifest_rejects_invalid_or_duplicate_entries(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        LicenceManifest.model_validate(_manifest_payload(**overrides))


@pytest.mark.parametrize("field_name", ["spdx_list_version", "standard", "upstreams"])
def test_manifest_requires_every_field(field_name: str) -> None:
    payload = _manifest_payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        LicenceManifest.model_validate(payload)


def test_manifest_allows_one_repository_at_two_commits() -> None:
    second = _upstream_payload(
        commit=OTHER_COMMIT, files=[_file_payload(path=f"owner__repo/{OTHER_COMMIT}/LICENSE")]
    )
    manifest = LicenceManifest.model_validate(
        _manifest_payload(upstreams=[_upstream_payload(), second])
    )
    assert len(manifest.upstreams) == 2
    assert manifest.upstream("github.com/OWNER/repo", OTHER_COMMIT) is manifest.upstreams[1]
    assert manifest.upstream("github.com/owner/repo", "d" * 40) is None
    assert manifest.standard_ids() == {"MIT"}


def test_manifest_round_trips_through_json() -> None:
    manifest = LicenceManifest.model_validate(
        _manifest_payload(upstreams=[_upstream_payload(note="Differs.")])
    )
    assert LicenceManifest.model_validate_json(manifest.model_dump_json()) == manifest


# --- Licence names -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("MIT", ("MIT",)),
        ("Apache-2.0", ("Apache-2.0",)),
        ("Apache 2.0", ("Apache-2.0",)),
        ("Apache 2", ("Apache-2.0",)),
        ("  Apache   2 ", ("Apache-2.0",)),
        ("BSD-3-Clause", ("BSD-3-Clause",)),
        ("LGPL-3.0-only", ("LGPL-3.0-only",)),
        ("MIT OR Apache-2.0", ("MIT", "Apache-2.0")),
        ("MIT AND Apache-2.0", ("MIT", "Apache-2.0")),
        ("MIT  AND  Apache-2.0", ("MIT", "Apache-2.0")),
    ],
)
def test_normalise_licence(name: str, expected: tuple[str, ...]) -> None:
    assert normalise_licence(name) == expected


@pytest.mark.parametrize("name", ["", "mit", "GPL-3.0-only", "BUSL-1.1", "UNLICENSED", "MIT AND X"])
def test_normalise_licence_rejects_unknown_names(name: str) -> None:
    with pytest.raises(ThirdPartyError, match="unknown licence name"):
        normalise_licence(name)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("// SPDX-License-Identifier: MIT\ncontract A {}\n", "MIT"),
        ("//SPDX-License-Identifier:Apache-2.0\n", "Apache-2.0"),
        ("/* SPDX-License-Identifier: LGPL-3.0-only */\n", "LGPL-3.0-only"),
        (
            "// SPDX-License-Identifier: MIT OR Apache-2.0\r\npragma solidity ^0.8.0;\n",
            "MIT OR Apache-2.0",
        ),
        (
            "// first\n// SPDX-License-Identifier: Apache 2\n// SPDX-License-Identifier: MIT\n",
            "Apache 2",
        ),
        ("contract A {}\n", None),
        ("", None),
    ],
)
def test_header_licence(text: str, expected: str | None) -> None:
    assert header_licence(text) == expected


# --- A small repository on disk ----------------------------------------------------

MIT_SOURCE = "// SPDX-License-Identifier: MIT\ncontract Corpus {}\n"
LGPL_SOURCE = "// SPDX-License-Identifier: LGPL-3.0-only\ncontract Held {}\n"
IMPORT_SOURCE = "// SPDX-License-Identifier: MIT\nuint256 constant X = 5;\n"
OWN_SOURCE = "// SPDX-License-Identifier: MIT\ncontract Fixture {}\n"
FRESH_SOURCE = "// SPDX-License-Identifier: MIT\ncontract Fresh {}\n"
FRESH_PATH = f"sources/fresh/{THIRD_COMMIT}/Fresh.sol"


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_repo(root: Path) -> None:
    """One corpus file, one held-out file with an import, one untouched file, one copy, one own."""
    _write(root, f"corpus/sources/repo/{COMMIT}/Corpus.sol", MIT_SOURCE)
    _write(
        root,
        "corpus/tracked_manifest.json",
        json.dumps(
            {
                "entries": [
                    {"corpus_id": "one", "public_location": "https://github.com/Owner/Repo"},
                    {"corpus_id": "fixture", "public_location": "local"},
                ]
            }
        ),
    )
    _write(
        root,
        "corpus/upstream_pins.json",
        json.dumps(
            {
                "pins": [
                    {
                        "corpus_id": "one",
                        "pinned": True,
                        "local_path": f"sources/repo/{COMMIT}/Corpus.sol",
                        "commit": COMMIT,
                    },
                    {"corpus_id": "fixture", "pinned": False},
                ]
            }
        ),
    )
    held = f"sources/held/{OTHER_COMMIT}/tree/src/Held.sol"
    imported = f"sources/held/{OTHER_COMMIT}/tree/src/Const.sol"
    _write(root, f"evals/heldout_dataset/{held}", LGPL_SOURCE)
    _write(root, f"evals/heldout_dataset/{imported}", IMPORT_SOURCE)
    _write(
        root,
        "evals/heldout_dataset/manifest.json",
        json.dumps(
            {
                "sources": [
                    {
                        "source_id": "held",
                        "repository": "github.com/other/held",
                        "commit": OTHER_COMMIT,
                        "local_path": held,
                        "license": "LGPL-3.0-only",
                        "imports": [{"local_path": imported, "license": "MIT"}],
                    }
                ]
            }
        ),
    )
    _write(root, f"evals/untouched_dataset/{FRESH_PATH}", FRESH_SOURCE)
    _write(
        root,
        "evals/untouched_dataset/manifest.json",
        json.dumps(
            {
                "sources": [
                    {
                        "source_id": "fresh",
                        "repository": "github.com/third/fresh",
                        "commit": THIRD_COMMIT,
                        "local_path": FRESH_PATH,
                        "license": "MIT",
                    }
                ]
            }
        ),
    )
    _write(root, "evals/golden_dataset/Corpus.sol", MIT_SOURCE)
    _write(root, "evals/golden_dataset/Fixture.sol", OWN_SOURCE)
    _write(root, "website/samples/Fixture.sol", OWN_SOURCE)
    texts = {
        "spdx/MIT.txt": "MIT text\n",
        "spdx/LGPL-3.0-only.txt": "LGPL text\n",
        "spdx/GPL-3.0-only.txt": "GPL text\n",
        f"owner__repo/{COMMIT}/LICENSE": "Copyright Owner\n",
    }
    for relative, text in texts.items():
        _write(root, f"third_party/licenses/{relative}", text)
    manifest = {
        "spdx_list_version": "v1",
        "standard": [
            {
                "spdx_id": name,
                "path": f"spdx/{name}.txt",
                "sha256": _digest(texts[f"spdx/{name}.txt"]),
            }
            for name in ("MIT", "LGPL-3.0-only", "GPL-3.0-only")
        ],
        "upstreams": [
            {
                "repository": "github.com/Owner/Repo",
                "commit": COMMIT,
                "files": [
                    {
                        "path": f"owner__repo/{COMMIT}/LICENSE",
                        "sha256": _digest(texts[f"owner__repo/{COMMIT}/LICENSE"]),
                    }
                ],
            },
            {
                "repository": "github.com/other/held",
                "commit": OTHER_COMMIT,
                "files": [],
                "note": "The repository licence differs.",
            },
            {"repository": "github.com/third/fresh", "commit": THIRD_COMMIT, "files": []},
        ],
    }
    _write(root, "third_party/licenses.json", json.dumps(manifest))


def _edit_json(root: Path, relative: str, change: Any) -> None:
    path = root / relative
    payload = json.loads(path.read_text(encoding="utf-8"))
    change(payload)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _make_repo(tmp_path)
    return tmp_path


def test_inventory_attributes_every_file(repo: Path) -> None:
    inventory = build_inventory(repo)
    by_path = {item.path: item for item in inventory.vendored}
    assert sorted(by_path) == [
        f"corpus/sources/repo/{COMMIT}/Corpus.sol",
        "evals/golden_dataset/Corpus.sol",
        f"evals/heldout_dataset/sources/held/{OTHER_COMMIT}/tree/src/Const.sol",
        f"evals/heldout_dataset/sources/held/{OTHER_COMMIT}/tree/src/Held.sol",
        f"evals/untouched_dataset/{FRESH_PATH}",
    ]
    fresh = by_path[f"evals/untouched_dataset/{FRESH_PATH}"]
    assert (fresh.repository, fresh.commit, fresh.licence) == (
        "github.com/third/fresh",
        THIRD_COMMIT,
        "MIT",
    )
    copy = by_path["evals/golden_dataset/Corpus.sol"]
    assert (copy.repository, copy.commit, copy.licence) == ("github.com/Owner/Repo", COMMIT, "MIT")
    held = by_path[f"evals/heldout_dataset/sources/held/{OTHER_COMMIT}/tree/src/Held.sol"]
    assert held.spdx_ids == ("LGPL-3.0-only",)
    assert inventory.project_written == (
        "evals/golden_dataset/Fixture.sol",
        "website/samples/Fixture.sol",
    )


def test_corpus_files_skip_unpinned_entries_and_read_the_header(repo: Path) -> None:
    (item,) = corpus_files(repo)
    assert item == VendoredFile(
        f"corpus/sources/repo/{COMMIT}/Corpus.sol", "github.com/Owner/Repo", COMMIT, "MIT"
    )


def test_heldout_files_include_imports(repo: Path) -> None:
    files = benchmark_files(HELDOUT_DIR, repo)
    assert [item.licence for item in files] == ["LGPL-3.0-only", "MIT"]
    assert {item.repository for item in files} == {"github.com/other/held"}


def test_untouched_files_are_read_from_their_own_manifest(repo: Path) -> None:
    (item,) = benchmark_files(UNTOUCHED_DIR, repo)
    assert item == VendoredFile(
        f"evals/untouched_dataset/{FRESH_PATH}", "github.com/third/fresh", THIRD_COMMIT, "MIT"
    )


def test_heldout_files_cover_every_benchmark_directory(repo: Path) -> None:
    assert BENCHMARK_DIRS == (HELDOUT_DIR, UNTOUCHED_DIR)
    assert heldout_files(repo) == benchmark_files(HELDOUT_DIR, repo) + benchmark_files(
        UNTOUCHED_DIR, repo
    )


def test_inventory_rejects_an_unlisted_untouched_file(repo: Path) -> None:
    _write(repo, "evals/untouched_dataset/sources/fresh/Stray.sol", "contract Stray {}\n")
    with pytest.raises(ThirdPartyError, match="untouched_dataset/sources/fresh/Stray.sol is not"):
        build_inventory(repo)


def test_inventory_rejects_a_missing_untouched_file(repo: Path) -> None:
    (repo / f"evals/untouched_dataset/{FRESH_PATH}").unlink()
    with pytest.raises(ThirdPartyError, match="listed file is missing"):
        build_inventory(repo)


def test_missing_untouched_manifest_is_rejected(repo: Path) -> None:
    (repo / "evals/untouched_dataset/manifest.json").unlink()
    with pytest.raises(ThirdPartyError, match="cannot read .*untouched_dataset/manifest.json"):
        build_inventory(repo)


@pytest.mark.parametrize("key", ["repository", "commit", "local_path", "license"])
def test_untouched_source_needs_every_field(repo: Path, key: str) -> None:
    _edit_json(
        repo,
        "evals/untouched_dataset/manifest.json",
        lambda payload: payload["sources"][0].pop(key),
    )
    with pytest.raises(ThirdPartyError, match="untouched_dataset source 'fresh'"):
        build_inventory(repo)


def test_untouched_upstream_without_a_licence_record_is_rejected(repo: Path) -> None:
    def change(payload: dict[str, Any]) -> None:
        payload["upstreams"] = [
            item for item in payload["upstreams"] if item["repository"] != "github.com/third/fresh"
        ]

    _edit_json(repo, "third_party/licenses.json", change)
    with pytest.raises(ThirdPartyError):
        check_licence_texts(build_inventory(repo), load_licence_manifest(repo), repo)


def test_inventory_rejects_a_file_no_manifest_lists(repo: Path) -> None:
    _write(repo, f"corpus/sources/repo/{COMMIT}/Extra.sol", MIT_SOURCE + "// more\n")
    with pytest.raises(ThirdPartyError, match="Extra.sol is not listed in any manifest"):
        build_inventory(repo)


def test_inventory_rejects_an_unlisted_heldout_file(repo: Path) -> None:
    _write(repo, "evals/heldout_dataset/sources/held/Stray.sol", "contract Stray {}\n")
    with pytest.raises(ThirdPartyError, match="Stray.sol is not listed"):
        build_inventory(repo)


def test_inventory_rejects_a_listed_file_that_is_missing(repo: Path) -> None:
    (repo / f"corpus/sources/repo/{COMMIT}/Corpus.sol").unlink()
    with pytest.raises(ThirdPartyError, match="cannot read"):
        build_inventory(repo)


def test_inventory_rejects_a_missing_heldout_file(repo: Path) -> None:
    (repo / f"evals/heldout_dataset/sources/held/{OTHER_COMMIT}/tree/src/Const.sol").unlink()
    with pytest.raises(ThirdPartyError, match="listed file is missing"):
        build_inventory(repo)


def test_corpus_file_without_a_licence_line_is_rejected(repo: Path) -> None:
    _write(repo, f"corpus/sources/repo/{COMMIT}/Corpus.sol", "contract Corpus {}\n")
    with pytest.raises(ThirdPartyError, match="has no SPDX licence line"):
        build_inventory(repo)


@pytest.mark.parametrize("location", ["local", "https://gitlab.com/a/b", "https://github.com/a"])
def test_pinned_corpus_entry_needs_a_github_location(repo: Path, location: str) -> None:
    def change(payload: dict[str, Any]) -> None:
        payload["entries"][0]["public_location"] = location

    _edit_json(repo, "corpus/tracked_manifest.json", change)
    with pytest.raises(ThirdPartyError, match="not a GitHub repository location"):
        build_inventory(repo)


def test_pin_without_a_tracked_entry_is_rejected(repo: Path) -> None:
    _edit_json(repo, "corpus/tracked_manifest.json", lambda payload: payload["entries"].pop(0))
    with pytest.raises(ThirdPartyError, match="is not in the tracked manifest"):
        build_inventory(repo)


@pytest.mark.parametrize("key", ["repository", "commit", "local_path", "license"])
def test_heldout_source_needs_every_field(repo: Path, key: str) -> None:
    _edit_json(
        repo, "evals/heldout_dataset/manifest.json", lambda payload: payload["sources"][0].pop(key)
    )
    with pytest.raises(ThirdPartyError, match=f"has no '{key}'"):
        build_inventory(repo)


@pytest.mark.parametrize("content", ["{not json", "[]", '{"sources": 3}', '{"sources": [3]}'])
def test_unreadable_manifest_is_rejected(repo: Path, content: str) -> None:
    (repo / "evals/heldout_dataset/manifest.json").write_text(content, encoding="utf-8")
    with pytest.raises(ThirdPartyError):
        build_inventory(repo)


def test_unknown_licence_in_a_manifest_is_rejected(repo: Path) -> None:
    def change(payload: dict[str, Any]) -> None:
        payload["sources"][0]["license"] = "BUSL-1.1"

    _edit_json(repo, "evals/heldout_dataset/manifest.json", change)
    with pytest.raises(ThirdPartyError, match="unknown licence name"):
        build_notices(repo)


# --- Licence texts -----------------------------------------------------------------


def test_complete_repository_passes_the_licence_check(repo: Path) -> None:
    inventory = build_inventory(repo)
    assert required_standard_ids(inventory) == {"MIT", "LGPL-3.0-only", "GPL-3.0-only"}
    check_licence_texts(inventory, load_licence_manifest(repo), repo)


def test_lgpl_file_needs_the_gpl_text(repo: Path) -> None:
    _edit_json(repo, "third_party/licenses.json", lambda payload: payload["standard"].pop(2))
    (repo / "third_party/licenses/spdx/GPL-3.0-only.txt").unlink()
    with pytest.raises(ThirdPartyError, match="no standard licence text for: GPL-3.0-only"):
        build_notices(repo)


def test_missing_standard_text_is_rejected(repo: Path) -> None:
    _edit_json(repo, "third_party/licenses.json", lambda payload: payload["standard"].pop(0))
    with pytest.raises(ThirdPartyError, match="no standard licence text for: MIT"):
        build_notices(repo)


def test_upstream_without_a_licence_record_is_rejected(repo: Path) -> None:
    _edit_json(repo, "third_party/licenses.json", lambda payload: payload["upstreams"].pop(1))
    with pytest.raises(ThirdPartyError, match="no licence record for github.com/other/held"):
        build_notices(repo)


def test_licence_record_for_no_file_is_rejected(repo: Path) -> None:
    def change(payload: dict[str, Any]) -> None:
        payload["upstreams"].append({"repository": "github.com/gone/away", "commit": COMMIT})

    _edit_json(repo, "third_party/licenses.json", change)
    with pytest.raises(ThirdPartyError, match="github.com/gone/away at .* matches no file"):
        build_notices(repo)


def test_missing_licence_file_is_rejected(repo: Path) -> None:
    (repo / f"third_party/licenses/owner__repo/{COMMIT}/LICENSE").unlink()
    with pytest.raises(ThirdPartyError, match="licence file is missing"):
        build_notices(repo)


@pytest.mark.parametrize("relative", ["spdx/MIT.txt", f"owner__repo/{COMMIT}/LICENSE"])
def test_edited_licence_file_is_rejected(repo: Path, relative: str) -> None:
    _write(repo, f"third_party/licenses/{relative}", "edited\n")
    with pytest.raises(ThirdPartyError, match="sha256 mismatch"):
        build_notices(repo)


def test_unrecorded_licence_file_is_rejected(repo: Path) -> None:
    _write(repo, f"third_party/licenses/owner__repo/{COMMIT}/NOTICE", "notice\n")
    with pytest.raises(ThirdPartyError, match="licence file is not recorded"):
        build_notices(repo)


@pytest.mark.parametrize("content", ["{not json", "{}", '{"standard": []}'])
def test_invalid_licence_manifest_is_rejected(repo: Path, content: str) -> None:
    (repo / "third_party/licenses.json").write_text(content, encoding="utf-8")
    with pytest.raises(ThirdPartyError, match="invalid licence manifest"):
        load_licence_manifest(repo)


def test_missing_licence_manifest_is_rejected(repo: Path) -> None:
    (repo / "third_party/licenses.json").unlink()
    with pytest.raises(ThirdPartyError, match="cannot read"):
        load_licence_manifest(repo)


# --- The rendered notices ----------------------------------------------------------


def test_notices_state_what_the_project_licence_covers(repo: Path) -> None:
    text = build_notices(repo)
    assert text.startswith("# Third-party notices\n")
    assert "covers the code, tests and documents written for this project" in text
    assert "The repository also holds 5 copies of Solidity files from 3 upstream revisions" in text
    assert "the held-out benchmark, the untouched benchmark split, and the golden" in text
    assert "The project's MIT licence does not apply to them." in text


def test_notices_count_files_per_licence(repo: Path) -> None:
    text = build_notices(repo)
    assert "| MIT | 4 | [`third_party/licenses/spdx/MIT.txt`]" in text
    assert "| LGPL-3.0-only | 1 | [`third_party/licenses/spdx/LGPL-3.0-only.txt`]" in text
    assert "| GPL-3.0-only | 0 | [`third_party/licenses/spdx/GPL-3.0-only.txt`]" in text
    assert "SPDX licence list, version v1." in text


def test_notices_list_copyleft_files_with_their_upstream(repo: Path) -> None:
    text = build_notices(repo)
    section = text[text.index("## Files under a copyleft licence") : text.index("## Upstream")]
    assert "Held.sol" in section
    assert "LGPL-3.0-only" in section
    assert "[other/held](https://github.com/other/held)" in section
    assert f"`{OTHER_COMMIT}`" in section
    assert "Corpus.sol" not in section


def test_notices_list_each_upstream_with_its_licence_files(repo: Path) -> None:
    text = build_notices(repo)
    section = text[text.index("## Upstream sources") : text.index("## Where")]
    rows = [line for line in section.splitlines() if line.startswith("| [")]
    assert len(rows) == 3
    assert rows[2] == (
        f"| [third/fresh](https://github.com/third/fresh) | `{THIRD_COMMIT}` "
        "| MIT | 1 | None at this commit |"
    )
    assert rows[0].startswith(f"| [other/held](https://github.com/other/held) | `{OTHER_COMMIT}`")
    assert rows[0].endswith("| LGPL-3.0-only, MIT | 2 | None at this commit |")
    assert f"| MIT | 2 | [`third_party/licenses/owner__repo/{COMMIT}/LICENSE`]" in rows[1]


def test_notices_explain_a_licence_difference(repo: Path) -> None:
    text = build_notices(repo)
    section = text[text.index("## Where the repository licence differs") : text.index("## Copied")]
    assert "- **other/held**: The repository licence differs. Copied: " in section
    assert "Held.sol" in section
    assert "Owner/Repo" not in section


def test_notices_list_every_copied_file_and_every_own_fixture(repo: Path) -> None:
    text = build_notices(repo)
    copied = text[text.index("## Copied files") : text.index("## Fixtures written")]
    assert len([line for line in copied.splitlines() if line.startswith("| `")]) == 5
    assert f"| `evals/untouched_dataset/{FRESH_PATH}` | MIT | third/fresh |" in copied
    assert "| `evals/golden_dataset/Corpus.sol` | MIT | Owner/Repo |" in copied
    own = text[text.index("## Fixtures written for this project") :]
    assert "- `evals/golden_dataset/Fixture.sol`" in own
    assert "- `website/samples/Fixture.sol`" in own
    assert "Corpus.sol" not in own


def test_notices_without_copyleft_files_or_differences_say_none() -> None:
    inventory = Inventory(
        vendored=(VendoredFile("corpus/sources/a/A.sol", "github.com/a/a", COMMIT, "MIT"),),
        project_written=(),
    )
    manifest = LicenceManifest.model_validate(
        _manifest_payload(upstreams=[{"repository": "github.com/a/a", "commit": COMMIT}])
    )
    text = render_notices(inventory, manifest)
    assert "## Files under a copyleft licence\n\nNone.\n" in text
    assert "## Where the repository licence differs from the file header\n\nNone.\n" in text


def test_dual_licensed_file_counts_under_both(repo: Path) -> None:
    inventory = Inventory(
        vendored=(
            VendoredFile("corpus/sources/a/A.sol", "github.com/a/a", COMMIT, "MIT OR Apache-2.0"),
        ),
        project_written=(),
    )
    payload = _manifest_payload(
        standard=[
            _standard_payload(),
            _standard_payload(spdx_id="Apache-2.0", path="spdx/Apache-2.0.txt"),
        ],
        upstreams=[{"repository": "github.com/a/a", "commit": COMMIT}],
    )
    text = render_notices(inventory, LicenceManifest.model_validate(payload))
    assert "| MIT | 1 |" in text
    assert "| Apache-2.0 | 1 |" in text
    assert "| `corpus/sources/a/A.sol` | MIT or Apache-2.0 | a/a |" in text
    assert "names two licences, as a choice or together, is counted under both" in text


@pytest.mark.parametrize(
    ("licence", "label"),
    [
        ("MIT AND Apache-2.0", "MIT and Apache-2.0"),
        ("MIT  AND  Apache-2.0", "MIT and Apache-2.0"),
        ("MIT\tAND\tApache-2.0", "MIT and Apache-2.0"),
        ("MIT OR Apache-2.0", "MIT or Apache-2.0"),
        ("MIT", "MIT"),
    ],
)
def test_licence_label_says_whether_both_licences_apply(licence: str, label: str) -> None:
    """Regression: a header with AND was shown as a choice between the two licences."""
    inventory = Inventory(
        vendored=(VendoredFile("corpus/sources/a/A.sol", "github.com/a/a", COMMIT, licence),),
        project_written=(),
    )
    payload = _manifest_payload(
        standard=[
            _standard_payload(),
            _standard_payload(spdx_id="Apache-2.0", path="spdx/Apache-2.0.txt"),
        ],
        upstreams=[{"repository": "github.com/a/a", "commit": COMMIT}],
    )
    text = render_notices(inventory, LicenceManifest.model_validate(payload))
    assert f"| `corpus/sources/a/A.sol` | {label} | a/a |" in text
    assert "| MIT | 1 |" in text


def test_notices_are_deterministic(repo: Path) -> None:
    assert build_notices(repo) == build_notices(repo)


# --- The command -------------------------------------------------------------------


def test_main_writes_the_notices(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "NOTICES.md"
    assert main(["--output", str(output)]) == 0
    assert output.read_text(encoding="utf-8") == build_notices()
    printed = capsys.readouterr().out
    assert f"Wrote {output}" in printed
    assert "copied files" in printed


# --- The committed repository ------------------------------------------------------


def test_committed_notices_match_a_fresh_run() -> None:
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == build_notices(), (
        "run: python -m pipeline.third_party_notices"
    )


def test_every_solidity_file_in_a_vendored_directory_is_accounted_for() -> None:
    inventory = build_inventory()
    listed = {item.path for item in inventory.vendored} | set(inventory.project_written)
    on_disk = {
        path.relative_to(ROOT).as_posix()
        for directory in VENDORED_DIRS
        for path in (ROOT / directory).rglob("*.sol")
    }
    assert on_disk == listed
    assert len(inventory.vendored) >= 90


def test_committed_licence_texts_are_complete_and_unchanged() -> None:
    inventory = build_inventory()
    manifest = load_licence_manifest()
    check_licence_texts(inventory, manifest)
    assert required_standard_ids(inventory) <= manifest.standard_ids()
    assert manifest.spdx_list_version.startswith("v")


@pytest.mark.parametrize(
    ("spdx_id", "phrase"),
    [
        ("MIT", "Permission is hereby granted, free of charge"),
        ("Apache-2.0", "Apache License"),
        ("BSD-3-Clause", "Redistribution and use in source and binary forms"),
        ("LGPL-3.0-only", "GNU LESSER GENERAL PUBLIC LICENSE"),
        ("GPL-3.0-only", "GNU GENERAL PUBLIC LICENSE"),
    ],
)
def test_standard_licence_text_is_the_named_licence(spdx_id: str, phrase: str) -> None:
    manifest = load_licence_manifest()
    (entry,) = [item for item in manifest.standard if item.spdx_id == spdx_id]
    text = (ROOT / LICENCE_DIR / entry.path).read_text(encoding="utf-8")
    assert phrase in text


def test_upstream_licence_files_are_text_and_not_empty() -> None:
    manifest = load_licence_manifest()
    for upstream in manifest.upstreams:
        for item in upstream.files:
            text = (ROOT / LICENCE_DIR / item.path).read_text(encoding="utf-8")
            assert len(text.strip()) > 100, item.path
            assert item.path.split("/")[1] == upstream.commit


def test_every_copyleft_copy_is_safe_sol_and_is_listed() -> None:
    inventory = build_inventory()
    copyleft = [item for item in inventory.vendored if COPYLEFT_IDS.intersection(item.spdx_ids)]
    assert sorted(Path(item.path).name for item in copyleft) == ["Safe.sol"] * 3
    notices = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    section = notices[
        notices.index("## Files under a copyleft licence") : notices.index("## Upstream")
    ]
    for item in copyleft:
        assert f"[`{item.path}`]({item.path})" in section


def test_upstreams_with_a_different_repository_licence_carry_a_note() -> None:
    manifest = load_licence_manifest()
    noted = {upstream.repository for upstream in manifest.upstreams if upstream.note}
    assert noted == {
        "github.com/Layr-Labs/eigenlayer-middleware",
        "github.com/eth-infinitism/account-abstraction",
        "github.com/nounsDAO/nouns-monorepo",
    }
    notices = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    assert "GPL-3.0. The header of the copied file names BSD-3-Clause" in notices
    assert "Business Source License 1.1" in notices
    assert "GPL-3.0. The header of the copied file names MIT." in notices


def test_fixtures_written_for_the_project_are_not_copies_of_a_corpus_file() -> None:
    inventory = build_inventory()
    names = {Path(path).name for path in inventory.project_written}
    assert {"Modexp.sol", "Groth16Verifier.sol", "BLS12Verifier.sol"} <= names
    assert "Safe.sol" not in names
    copied = {
        hashlib.sha256((ROOT / item.path).read_bytes()).hexdigest() for item in inventory.vendored
    }
    for path in inventory.project_written:
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() not in copied


def test_readme_points_to_the_notices() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("## License") :]
    assert "This project is licensed under the MIT License." in section
    assert "[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)" in section
    assert "third_party/licenses/" in section
    assert "python -m pipeline.third_party_notices" in section
    assert "LGPL-3.0" in section


def test_notices_module_makes_no_network_or_model_call() -> None:
    source = Path(third_party_notices.__file__).read_text(encoding="utf-8")
    for name in ("urllib", "requests", "httpx", "socket", "subprocess", "openai", "anthropic"):
        assert f"import {name}" not in source
        assert f"from {name}" not in source
    assert "from llm" not in source


# --- Fonts the website serves: the record ----------------------------------------------------

FONT_BYTES = b"wOF2" + b"\x00" * 60
FONT_LICENCE_TEXT = (
    "Copyright 2022 The Sample Project Authors\n\nSIL OPEN FONT LICENSE Version 1.1\n"
)
FONT_SOURCE = "https://fonts.gstatic.com/s/sample/v9/_Xms-HUzqDCFdgfMm4S9DaRvzig.woff2"
FONT_LICENCE_SOURCE = f"https://raw.githubusercontent.com/google/fonts/{COMMIT}/ofl/sample/OFL.txt"


def _font_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "family": "Sample Sans",
        "path": "sample-latin.woff2",
        "sha256": hashlib.sha256(FONT_BYTES).hexdigest(),
        "source": FONT_SOURCE,
        "licence": "OFL-1.1",
        "licence_path": "sample-OFL.txt",
        "licence_sha256": _digest(FONT_LICENCE_TEXT),
        "licence_source": FONT_LICENCE_SOURCE,
    }
    payload.update(overrides)
    return payload


FONT_FIELDS = sorted(_font_payload())


def test_font_record_accepts_a_complete_entry() -> None:
    font = WebFont.model_validate(_font_payload())
    assert font.family == "Sample Sans"
    assert font.path == "sample-latin.woff2"
    assert font.licence == "OFL-1.1"
    assert font.licence_path == "sample-OFL.txt"
    assert WebFont.model_validate_json(font.model_dump_json()) == font


@pytest.mark.parametrize(
    "overrides",
    [
        {"family": ""},
        {"family": " "},
        {"family": "Sample  Sans"},
        {"family": " Sample"},
        {"family": "Sample/Sans"},
        {"family": 'Sample"; src: url(x)'},
        {"family": None},
        {"path": ""},
        {"path": "fonts/sample-latin.woff2"},
        {"path": "../sample-latin.woff2"},
        {"path": "/sample-latin.woff2"},
        {"path": "sample-latin.ttf"},
        {"path": "sample-latin.woff"},
        {"path": "Sample-Latin.woff2"},
        {"path": ".woff2"},
        {"path": "sample latin.woff2"},
        {"path": None},
        {"sha256": ""},
        {"sha256": "c" * 63},
        {"sha256": "C" * 64},
        {"sha256": "g" * 64},
        {"sha256": None},
        {"source": ""},
        {"source": FONT_SOURCE.replace("https://", "http://")},
        {"source": FONT_SOURCE.replace("fonts.gstatic.com", "fonts.gstatic.com.example.org")},
        {"source": FONT_SOURCE.replace("fonts.gstatic.com", "example.org")},
        {"source": FONT_SOURCE.removesuffix(".woff2") + ".ttf"},
        {"source": FONT_SOURCE + "?x=1"},
        {"source": "https://fonts.gstatic.com/s/sample/../v9/a.woff2"},
        {"source": None},
        {"licence": ""},
        {"licence": "MIT"},
        {"licence": "ofl-1.1"},
        {"licence": None},
        {"licence_path": ""},
        {"licence_path": "OFL.txt"},
        {"licence_path": "sample-OFL.md"},
        {"licence_path": "licences/sample-OFL.txt"},
        {"licence_path": "../sample-OFL.txt"},
        {"licence_path": None},
        {"licence_sha256": ""},
        {"licence_sha256": "c" * 65},
        {"licence_sha256": None},
        {"licence_source": ""},
        {"licence_source": FONT_LICENCE_SOURCE.replace(COMMIT, "main")},
        {"licence_source": FONT_LICENCE_SOURCE.replace(COMMIT, COMMIT[:39])},
        {"licence_source": FONT_LICENCE_SOURCE.replace("google/fonts", "other/fonts")},
        {"licence_source": FONT_LICENCE_SOURCE.replace("https://", "http://")},
        {"licence_source": FONT_LICENCE_SOURCE.replace("/ofl/", "/apache/")},
        {"licence_source": FONT_LICENCE_SOURCE.replace("OFL.txt", "METADATA.pb")},
        {"licence_source": None},
    ],
)
def test_font_record_rejects_invalid_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        WebFont.model_validate(_font_payload(**overrides))


@pytest.mark.parametrize("field_name", FONT_FIELDS)
def test_font_record_requires_every_field(field_name: str) -> None:
    payload = _font_payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        WebFont.model_validate(payload)


def test_font_record_has_the_eight_fields_and_forbids_others() -> None:
    assert sorted(WebFont.model_fields) == FONT_FIELDS
    assert len(FONT_FIELDS) == 8
    with pytest.raises(ValidationError):
        WebFont.model_validate(_font_payload(weight="400"))


def test_manifest_without_fonts_has_none() -> None:
    manifest = LicenceManifest.model_validate(_manifest_payload())
    assert manifest.fonts == []
    assert LicenceManifest.model_validate_json(manifest.model_dump_json()) == manifest


def test_manifest_with_fonts_round_trips_through_json() -> None:
    second = _font_payload(
        family="Sample Mono", path="sample-mono-latin.woff2", licence_path="sample-mono-OFL.txt"
    )
    manifest = LicenceManifest.model_validate(_manifest_payload(fonts=[_font_payload(), second]))
    assert [font.family for font in manifest.fonts] == ["Sample Sans", "Sample Mono"]
    assert LicenceManifest.model_validate_json(manifest.model_dump_json()) == manifest


@pytest.mark.parametrize(
    "second",
    [
        {},
        {"path": "other-latin.woff2", "licence_path": "other-OFL.txt"},
        {"family": "sample sans", "path": "other-latin.woff2", "licence_path": "other-OFL.txt"},
        {"family": "Other", "licence_path": "other-OFL.txt"},
        {"family": "Other", "path": "other-latin.woff2"},
    ],
)
def test_manifest_rejects_a_font_listed_twice(second: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        LicenceManifest.model_validate(
            _manifest_payload(fonts=[_font_payload(), _font_payload(**second)])
        )


@pytest.mark.parametrize("fonts", [None, "sample-latin.woff2", [None], [{"family": "Sample"}]])
def test_manifest_rejects_a_malformed_font_list(fonts: Any) -> None:
    with pytest.raises(ValidationError):
        LicenceManifest.model_validate(_manifest_payload(fonts=fonts))


# --- Fonts the website serves: the files -----------------------------------------------------


def _add_font(root: Path) -> None:
    """Give the small repository one served font, its licence text and its record."""
    directory = root / FONT_DIR
    directory.mkdir(parents=True)
    (directory / "sample-latin.woff2").write_bytes(FONT_BYTES)
    (directory / "sample-OFL.txt").write_text(FONT_LICENCE_TEXT, encoding="utf-8")
    _edit_json(root, "third_party/licenses.json", lambda data: data.update(fonts=[_font_payload()]))


@pytest.fixture
def font_repo(repo: Path) -> Path:
    _add_font(repo)
    return repo


def test_repository_without_fonts_passes_the_font_check(repo: Path) -> None:
    assert not (repo / FONT_DIR).exists()
    check_fonts(load_licence_manifest(repo), repo)
    section = build_notices(repo).split("## Fonts the website serves")[1]
    assert section.strip() == "None."


def test_recorded_font_passes_the_font_check(font_repo: Path) -> None:
    manifest = load_licence_manifest(font_repo)
    assert len(manifest.fonts) == 1
    check_fonts(manifest, font_repo)


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("sample-latin.woff2", "font file is missing: website/fonts/sample-latin.woff2"),
        ("sample-OFL.txt", "font licence text is missing: website/fonts/sample-OFL.txt"),
    ],
)
def test_missing_font_or_licence_text_is_rejected(font_repo: Path, name: str, message: str) -> None:
    (font_repo / FONT_DIR / name).unlink()
    with pytest.raises(ThirdPartyError, match=message):
        check_fonts(load_licence_manifest(font_repo), font_repo)
    with pytest.raises(ThirdPartyError, match=message):
        build_notices(font_repo)


@pytest.mark.parametrize("name", ["sample-latin.woff2", "sample-OFL.txt"])
def test_changed_font_or_licence_text_is_rejected(font_repo: Path, name: str) -> None:
    path = font_repo / FONT_DIR / name
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ThirdPartyError, match=f"sha256 mismatch for website/fonts/{name}"):
        check_fonts(load_licence_manifest(font_repo), font_repo)
    with pytest.raises(ThirdPartyError, match="sha256 mismatch"):
        build_notices(font_repo)


@pytest.mark.parametrize(
    "name", ["extra-latin.woff2", "notes.txt", "nested/extra.woff2", ".hidden"]
)
def test_unrecorded_file_beside_the_fonts_is_rejected(font_repo: Path, name: str) -> None:
    path = font_repo / FONT_DIR / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(FONT_BYTES)
    with pytest.raises(ThirdPartyError, match="font file is not recorded: website/fonts/"):
        check_fonts(load_licence_manifest(font_repo), font_repo)
    with pytest.raises(ThirdPartyError, match="font file is not recorded"):
        build_notices(font_repo)


def test_font_file_with_no_record_at_all_is_rejected(repo: Path) -> None:
    (repo / FONT_DIR).mkdir(parents=True)
    (repo / FONT_DIR / "sample-latin.woff2").write_bytes(FONT_BYTES)
    with pytest.raises(ThirdPartyError, match="font file is not recorded"):
        check_fonts(load_licence_manifest(repo), repo)


def test_invalid_font_record_makes_the_manifest_unreadable(font_repo: Path) -> None:
    _edit_json(
        font_repo,
        "third_party/licenses.json",
        lambda data: data["fonts"][0].update(source="https://example.org/sample.woff2"),
    )
    with pytest.raises(ThirdPartyError, match="invalid licence manifest"):
        load_licence_manifest(font_repo)


def test_notices_list_each_font_with_its_licence_text_and_source(font_repo: Path) -> None:
    notices = build_notices(font_repo)
    section = notices.split("## Fonts the website serves")[1]
    assert "The website serves 1 font files from [`website/fonts`](website/fonts)" in section
    assert "SIL Open Font License 1.1" in section
    assert "MIT licence does not apply to them" in section
    assert (
        "| Sample Sans | [`website/fonts/sample-latin.woff2`](website/fonts/sample-latin.woff2) "
        "| OFL-1.1 | [`website/fonts/sample-OFL.txt`](website/fonts/sample-OFL.txt) "
        f"| <{FONT_SOURCE}> |"
    ) in section
    assert f"- Sample Sans: <{FONT_LICENCE_SOURCE}>" in section
    assert notices.index("## Fixtures written for this project") < notices.index(
        "## Fonts the website serves"
    )
    assert build_notices(font_repo) == notices


def test_notices_list_fonts_in_file_name_order(font_repo: Path) -> None:
    (font_repo / FONT_DIR / "a-mono-latin.woff2").write_bytes(FONT_BYTES)
    (font_repo / FONT_DIR / "a-mono-OFL.txt").write_text(FONT_LICENCE_TEXT, encoding="utf-8")
    second = _font_payload(
        family="Zed Mono", path="a-mono-latin.woff2", licence_path="a-mono-OFL.txt"
    )
    _edit_json(font_repo, "third_party/licenses.json", lambda data: data["fonts"].append(second))
    section = build_notices(font_repo).split("## Fonts the website serves")[1]
    assert "The website serves 2 font files" in section
    assert section.index("| Zed Mono |") < section.index("| Sample Sans |")
    assert section.index("- Zed Mono:") < section.index("- Sample Sans:")


# --- Fonts the website serves: the committed files -------------------------------------------


def test_committed_fonts_are_recorded_and_unchanged() -> None:
    manifest = load_licence_manifest()
    check_fonts(manifest)
    assert {font.family for font in manifest.fonts} == {"Figtree", "JetBrains Mono"}
    on_disk = {path.name for path in (ROOT / FONT_DIR).iterdir()}
    assert on_disk == {name for font in manifest.fonts for name in (font.path, font.licence_path)}


def test_committed_font_files_are_woff2_and_their_licence_is_the_open_font_licence() -> None:
    for font in load_licence_manifest().fonts:
        assert (ROOT / FONT_DIR / font.path).read_bytes()[:4] == b"wOF2", font.path
        text = (ROOT / FONT_DIR / font.licence_path).read_text(encoding="utf-8")
        assert text.startswith("Copyright 20"), font.licence_path
        assert f"The {font.family} Project Authors" in text
        assert "SIL OPEN FONT LICENSE Version 1.1" in text
        assert "Reserved Font Name" in text
        assert "with Reserved Font Name" not in text


def test_stylesheet_uses_exactly_the_recorded_fonts() -> None:
    css = (ROOT / "website" / "styles.css").read_text(encoding="utf-8")
    manifest = load_licence_manifest()
    used = set(re.findall(r'url\("fonts/([^"]+)"\)', css))
    assert used == {font.path for font in manifest.fonts}
    for font in manifest.fonts:
        assert f'font-family: "{font.family}";' in css


def test_committed_notices_and_readme_name_the_fonts() -> None:
    notices = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    section = notices.split("## Fonts the website serves")[1]
    for font in load_licence_manifest().fonts:
        assert f"| {font.family} |" in section
        assert font.source in section
        assert font.licence_source in section
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    licence = readme[readme.index("## License") :]
    assert "`website/fonts/`" in licence
    assert "SIL Open Font License 1.1" in licence
