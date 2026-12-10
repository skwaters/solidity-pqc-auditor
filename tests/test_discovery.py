"""Unit tests for Solidity file discovery and ignore patterns."""

from __future__ import annotations

from pathlib import Path

import pytest

from pipeline.audit import PipelineError
from pipeline.discovery import (
    DEFAULT_IGNORE_DIR_NAMES,
    discover_solidity_files,
    path_is_under_ignored_dir,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN = REPO_ROOT / "evals" / "golden_dataset"


def test_discover_single_sol_file() -> None:
    path = GOLDEN / "ECDSA.sol"
    assert discover_solidity_files(path) == [path]


def test_discover_directory_finds_golden_contracts() -> None:
    files = discover_solidity_files(GOLDEN)
    names = {path.name for path in files}
    assert "ECDSA.sol" in names
    assert "ERC20.sol" in names
    assert all(path.suffix == ".sol" for path in files)
    assert files == sorted(files)


def test_discover_skips_ignored_dependency_dirs(tmp_path: Path) -> None:
    keep = tmp_path / "contracts" / "Vault.sol"
    keep.parent.mkdir(parents=True)
    keep.write_text("contract Vault {}", encoding="utf-8")

    ignored_locations = [
        tmp_path / "node_modules" / "oz" / "ECDSA.sol",
        tmp_path / "lib" / "forge-std" / "Test.sol",
        tmp_path / "out" / "Vault.sol",
        tmp_path / "cache" / "Cache.sol",
        tmp_path / "artifacts" / "Hook.sol",
        tmp_path / "broadcast" / "Run.sol",
    ]
    for path in ignored_locations:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("// ignored", encoding="utf-8")

    discovered = discover_solidity_files(tmp_path)
    assert discovered == [keep]


def test_discover_respects_custom_ignore_set(tmp_path: Path) -> None:
    tracked = tmp_path / "lib" / "Keep.sol"
    tracked.parent.mkdir(parents=True)
    tracked.write_text("contract Keep {}", encoding="utf-8")

    with_default = discover_solidity_files(tmp_path)
    assert with_default == []

    with_empty_ignore = discover_solidity_files(tmp_path, ignore_dir_names=frozenset())
    assert with_empty_ignore == [tracked]


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("contracts/A.sol", False),
        ("node_modules/pkg/A.sol", True),
        ("lib/forge-std/A.sol", True),
        ("src/out/nested/A.sol", True),  # 'out' directory component
        (".git/hooks/A.sol", True),
    ],
)
def test_path_is_under_ignored_dir(tmp_path: Path, relative: str, expected: bool) -> None:
    # Path component checks do not require the file to exist on disk.
    file_path = tmp_path / relative
    assert (
        path_is_under_ignored_dir(
            file_path,
            root=tmp_path,
            ignore_dir_names=DEFAULT_IGNORE_DIR_NAMES,
        )
        is expected
    )


def test_discover_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(PipelineError, match="does not exist"):
        discover_solidity_files(tmp_path / "missing")


def test_discover_non_sol_file_raises(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("hi", encoding="utf-8")
    with pytest.raises(PipelineError, match="expected a .sol file"):
        discover_solidity_files(path)


def test_discover_empty_directory_returns_empty(tmp_path: Path) -> None:
    assert discover_solidity_files(tmp_path) == []
