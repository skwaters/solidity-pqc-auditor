"""Tests for the files a held-out source imports (issue #94)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from evals.heldout import (
    DEFAULT_DATASET,
    HeldoutError,
    HeldoutManifest,
    HeldoutSource,
    ImportedFile,
    load_heldout_manifest,
    load_verified_source,
    run_heldout_eval,
    verify_imported_file,
)
from pydantic import ValidationError

COMMIT = "a" * 40
SHA256 = "b" * 64
ROOT = f"sources/repo/{COMMIT}/tree/"

# Licences an imported file may state, as an SPDX line or in a prose header.
PERMISSIVE_LICENCES = frozenset({"MIT", "BSD-3-Clause", "Apache-2.0"})

CONSTANTS_SOURCE = "// SPDX-License-Identifier: MIT\naddress constant MODEXP = address(0x05);\n"
CALLER_SOURCE = (
    "// SPDX-License-Identifier: MIT\n"
    'import "./Constants.sol";\n'
    "contract A {\n"
    "    function f(bytes memory input) external view returns (bool ok) {\n"
    "        (ok, ) = MODEXP.staticcall(input);\n"
    "    }\n"
    "}\n"
)
CALLER_LABEL = {"line": 5, "kind": "MODEXP_PRECOMPILE", "text": "MODEXP.staticcall("}


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _import_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "upstream_path": "src/Constants.sol",
        "local_path": ROOT + "src/Constants.sol",
        "license": "MIT",
        "sha256": SHA256,
    }
    payload.update(overrides)
    return payload


def _source_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "source_id": "example",
        "repository": "github.com/example/repo",
        "ref": "v1.0.0",
        "commit": COMMIT,
        "upstream_path": "src/Example.sol",
        "local_path": ROOT + "src/Example.sol",
        "license": "MIT",
        "sha256": SHA256,
        "role": "library",
        "sinks": [CALLER_LABEL],
        "imports": [_import_payload()],
    }
    payload.update(overrides)
    return payload


def _write_dataset(tmp_path: Path) -> Path:
    """Create a source that needs one imported file, and return the manifest path."""
    for name, text in (("Example.sol", CALLER_SOURCE), ("Constants.sol", CONSTANTS_SOURCE)):
        target = tmp_path / ROOT / "src" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    payload = _source_payload(
        sha256=_digest(CALLER_SOURCE),
        imports=[_import_payload(sha256=_digest(CONSTANTS_SOURCE))],
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"sources": [payload]}), encoding="utf-8")
    return manifest


# --- The imported file contract ---------------------------------------------------


def test_imported_file_accepts_a_valid_payload() -> None:
    imported = ImportedFile.model_validate(_import_payload())
    assert imported.upstream_path == "src/Constants.sol"
    assert imported.local_path == ROOT + "src/Constants.sol"
    assert imported.license == "MIT"
    assert imported.sha256 == SHA256


@pytest.mark.parametrize(
    "overrides",
    [
        {"upstream_path": ""},
        {"upstream_path": "   "},
        {"upstream_path": None},
        {"upstream_path": 3},
        {"license": ""},
        {"license": "\t"},
        {"license": None},
        {"local_path": ""},
        {"local_path": None},
        {"local_path": "/abs/tree/src/Constants.sol"},
        {"local_path": "sources/../../src/Constants.sol"},
        {"local_path": ROOT + "src/Constants.txt"},
        {"local_path": ROOT + "src/Constants"},
        {"sha256": ""},
        {"sha256": None},
        {"sha256": "b" * 63},
        {"sha256": "b" * 65},
        {"sha256": "B" * 64},
        {"sha256": "g" * 64},
    ],
)
def test_imported_file_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ImportedFile.model_validate(_import_payload(**overrides))


@pytest.mark.parametrize("field_name", ["upstream_path", "local_path", "license", "sha256"])
def test_imported_file_requires_every_field(field_name: str) -> None:
    payload = _import_payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        ImportedFile.model_validate(payload)


def test_imported_file_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        ImportedFile.model_validate(_import_payload(sinks=[]))


# --- Imports on a source ----------------------------------------------------------


def test_source_accepts_imports_stored_beside_it() -> None:
    source = HeldoutSource.model_validate(_source_payload())
    assert [imported.upstream_path for imported in source.imports] == ["src/Constants.sol"]


def test_source_defaults_to_no_imports_when_the_field_is_omitted() -> None:
    payload = _source_payload()
    del payload["imports"]
    assert HeldoutSource.model_validate(payload).imports == []


def test_source_without_imports_may_keep_a_flat_local_path() -> None:
    payload = _source_payload(local_path=f"sources/repo/{COMMIT}/Example.sol", imports=[])
    assert HeldoutSource.model_validate(payload).imports == []


@pytest.mark.parametrize(
    "local_path",
    [
        f"sources/repo/{COMMIT}/Example.sol",
        f"sources/repo/{COMMIT}/tree/lib/Example.sol",
        f"sources/repo/{COMMIT}/tree/xsrc/Example.sol",
    ],
)
def test_source_with_imports_must_keep_its_upstream_path(local_path: str) -> None:
    with pytest.raises(ValidationError, match="must end with its upstream_path"):
        HeldoutSource.model_validate(_source_payload(local_path=local_path))


@pytest.mark.parametrize(
    "local_path",
    [
        f"sources/repo/{COMMIT}/Constants.sol",
        f"sources/repo/{COMMIT}/tree/Constants.sol",
        f"sources/other/{COMMIT}/tree/src/Constants.sol",
        ROOT + "src/Other.sol",
    ],
)
def test_import_must_be_stored_at_its_upstream_path(local_path: str) -> None:
    payload = _source_payload(imports=[_import_payload(local_path=local_path)])
    with pytest.raises(ValidationError, match="must be stored at"):
        HeldoutSource.model_validate(payload)


def test_source_rejects_the_same_import_twice() -> None:
    payload = _source_payload(imports=[_import_payload(), _import_payload()])
    with pytest.raises(ValidationError, match="duplicate import"):
        HeldoutSource.model_validate(payload)


def test_source_rejects_itself_as_an_import() -> None:
    own = _import_payload(upstream_path="src/Example.sol", local_path=ROOT + "src/Example.sol")
    with pytest.raises(ValidationError, match="duplicate import"):
        HeldoutSource.model_validate(_source_payload(imports=[own]))


@pytest.mark.parametrize("imports", [None, "src/Constants.sol", [3], [{"upstream_path": "x"}]])
def test_source_rejects_malformed_imports(imports: Any) -> None:
    with pytest.raises(ValidationError):
        HeldoutSource.model_validate(_source_payload(imports=imports))


def test_manifest_rejects_a_file_that_is_both_scored_and_imported() -> None:
    first = _source_payload()
    second = _source_payload(
        source_id="constants",
        upstream_path="src/Constants.sol",
        local_path=ROOT + "src/Constants.sol",
        imports=[],
    )
    with pytest.raises(ValidationError, match="both a scored source and an import"):
        HeldoutManifest.model_validate({"sources": [first, second]})


def test_two_sources_may_share_an_imported_file() -> None:
    first = _source_payload()
    second = _source_payload(
        source_id="second",
        upstream_path="src/Second.sol",
        local_path=ROOT + "src/Second.sol",
    )
    manifest = HeldoutManifest.model_validate({"sources": [first, second]})
    assert [len(source.imports) for source in manifest.sources] == [1, 1]


def test_manifest_with_imports_round_trips_through_json() -> None:
    manifest = HeldoutManifest.model_validate({"sources": [_source_payload()]})
    restored = HeldoutManifest.model_validate_json(manifest.model_dump_json())
    assert restored == manifest
    assert restored.sources[0].imports[0].sha256 == SHA256


# --- Verifying imports on disk ----------------------------------------------------


def test_source_with_a_matching_import_loads(tmp_path: Path) -> None:
    source = load_heldout_manifest(_write_dataset(tmp_path)).sources[0]
    assert load_verified_source(source, tmp_path) == CALLER_SOURCE
    verify_imported_file(source, source.imports[0], tmp_path)


def test_missing_import_raises(tmp_path: Path) -> None:
    source = load_heldout_manifest(_write_dataset(tmp_path)).sources[0]
    (tmp_path / source.imports[0].local_path).unlink()
    with pytest.raises(HeldoutError, match="import of example not found"):
        load_verified_source(source, tmp_path)
    with pytest.raises(HeldoutError, match="not found"):
        verify_imported_file(source, source.imports[0], tmp_path)


def test_import_that_is_a_directory_raises(tmp_path: Path) -> None:
    source = load_heldout_manifest(_write_dataset(tmp_path)).sources[0]
    path = tmp_path / source.imports[0].local_path
    path.unlink()
    path.mkdir()
    with pytest.raises(HeldoutError, match="not found"):
        load_verified_source(source, tmp_path)


def test_edited_import_raises(tmp_path: Path) -> None:
    source = load_heldout_manifest(_write_dataset(tmp_path)).sources[0]
    path = tmp_path / source.imports[0].local_path
    path.write_text(CONSTANTS_SOURCE.replace("0x05", "0x04"), encoding="utf-8")
    with pytest.raises(HeldoutError, match="sha256 mismatch for import src/Constants.sol"):
        load_verified_source(source, tmp_path)
    with pytest.raises(HeldoutError, match="sha256 mismatch"):
        run_heldout_eval(tmp_path / "manifest.json")


def test_run_reports_a_sink_whose_constant_is_imported(tmp_path: Path) -> None:
    metrics = run_heldout_eval(_write_dataset(tmp_path))
    assert (metrics.true_positives, metrics.false_negatives, metrics.false_positives) == (1, 0, 0)


def test_run_does_not_scan_or_score_the_imported_file(tmp_path: Path) -> None:
    """A sink inside an imported file is neither a finding nor a label."""
    manifest_path = _write_dataset(tmp_path)
    imported_text = CONSTANTS_SOURCE + (
        "function g(bytes32 h, uint8 v, bytes32 r, bytes32 s) pure returns (address) {\n"
        "    return ecrecover(h, v, r, s);\n"
        "}\n"
    )
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload["sources"][0]["imports"][0]["sha256"] = _digest(imported_text)
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / ROOT / "src" / "Constants.sol").write_text(imported_text, encoding="utf-8")
    metrics = run_heldout_eval(manifest_path)
    assert [score.source_id for score in metrics.sources] == ["example"]
    assert (metrics.labelled, metrics.true_positives, metrics.false_positives) == (1, 1, 0)


# --- The committed dataset --------------------------------------------------------


def _sources_with_imports() -> list[HeldoutSource]:
    return [source for source in load_heldout_manifest().sources if source.imports]


def test_committed_imports_match_their_hashes() -> None:
    sources = _sources_with_imports()
    assert len(sources) >= 4
    for source in sources:
        for imported in source.imports:
            verify_imported_file(source, imported)


def test_committed_imports_sit_under_the_source_commit() -> None:
    for source in _sources_with_imports():
        root = source.local_path[: -len(source.upstream_path)]
        assert root.endswith(f"/{source.commit}/tree/"), source.source_id
        for imported in source.imports:
            assert imported.local_path == root + imported.upstream_path


def test_committed_imports_state_a_permissive_licence() -> None:
    """Each file carries its licence, as an SPDX line or as a sentence in its header."""
    for source in _sources_with_imports():
        for imported in source.imports:
            assert imported.license in PERMISSIVE_LICENCES, imported.local_path
            text = (DEFAULT_DATASET / imported.local_path).read_text(encoding="utf-8")
            stated = (
                f"SPDX-License-Identifier: {imported.license}" in text
                or f"licensed under {imported.license} License" in text
            )
            assert stated, imported.local_path


def test_every_vendored_file_is_a_source_or_an_import() -> None:
    manifest = load_heldout_manifest()
    scored = {source.local_path for source in manifest.sources}
    imported = {item.local_path for source in manifest.sources for item in source.imports}
    on_disk = {
        path.relative_to(DEFAULT_DATASET).as_posix()
        for path in (DEFAULT_DATASET / "sources").rglob("*.sol")
    }
    assert scored.isdisjoint(imported)
    assert on_disk == scored | imported


def test_git_does_not_ignore_a_vendored_file() -> None:
    """An upstream path such as ``contracts/lib/`` must not fall under an ignore rule.

    An ignored file passes every test on the machine that has it and is missing
    everywhere else.
    """
    repo_root = Path(__file__).resolve().parents[1]
    git = shutil.which("git")
    if git is None or not (repo_root / ".git").exists():
        pytest.skip("not a git checkout")
    manifest = load_heldout_manifest()
    paths = [source.local_path for source in manifest.sources]
    paths += [item.local_path for source in manifest.sources for item in source.imports]
    result = subprocess.run(
        [git, "check-ignore", "--no-index", "--stdin"],
        cwd=DEFAULT_DATASET,
        input="\n".join(paths) + "\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode in (0, 1), result.stderr
    assert result.stdout.split() == []


def test_committed_imports_are_not_golden_corpus_or_sample_files() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    other_roots = [
        repo_root / "evals" / "golden_dataset",
        repo_root / "corpus" / "sources",
        repo_root / "website" / "samples",
    ]
    others = {
        hashlib.sha256(path.read_bytes()).hexdigest()
        for root in other_roots
        for path in root.rglob("*.sol")
    }
    imported = {item.sha256 for source in _sources_with_imports() for item in source.imports}
    assert imported
    assert imported.isdisjoint(others)


def test_committed_sources_with_imports_need_them(tmp_path: Path) -> None:
    """Without the imported files, the sinks behind an imported constant are not reported."""
    dataset = tmp_path / "dataset"
    shutil.copytree(DEFAULT_DATASET, dataset)
    manifest = load_heldout_manifest(dataset / "manifest.json")
    with_imports = {source.source_id for source in manifest.sources if source.imports}
    full = {score.source_id: score for score in run_heldout_eval(dataset / "manifest.json").sources}

    payload = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    for entry in payload["sources"]:
        for imported in entry.pop("imports", []):
            (dataset / imported["local_path"]).unlink()
    (dataset / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")
    bare = {score.source_id: score for score in run_heldout_eval(dataset / "manifest.json").sources}

    for source_id, score in full.items():
        if source_id in with_imports:
            assert len(bare[source_id].missed) > len(score.missed), source_id
            assert score.missed == (), source_id
        else:
            assert bare[source_id] == score, source_id
