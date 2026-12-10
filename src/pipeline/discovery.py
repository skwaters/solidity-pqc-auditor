"""Discover Solidity sources under a path while skipping noisy dependency trees."""

from __future__ import annotations

from pathlib import Path

from pipeline.audit import PipelineError

# Common Foundry/Hardhat/Node noise. Matched against directory name components.
DEFAULT_IGNORE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "lib",
        "out",
        "cache",
        "artifacts",
        "broadcast",
        "typechain-types",
        "deps",
    }
)


def path_is_under_ignored_dir(
    file_path: Path,
    *,
    root: Path,
    ignore_dir_names: frozenset[str] = DEFAULT_IGNORE_DIR_NAMES,
) -> bool:
    """Return True if any directory component under ``root`` is ignored."""
    try:
        relative = file_path.resolve().relative_to(root.resolve())
    except ValueError:
        relative = file_path
    # Only directory parts matter; the filename itself is never an ignore token.
    return any(part in ignore_dir_names for part in relative.parts[:-1])


def discover_solidity_files(
    path: str | Path,
    *,
    ignore_dir_names: frozenset[str] = DEFAULT_IGNORE_DIR_NAMES,
) -> list[Path]:
    """Return sorted ``.sol`` files for a file or directory path.

    When ``path`` is a directory, recursively finds ``**/*.sol`` and skips paths
    whose relative directory components match ``ignore_dir_names``.
    """
    target = Path(path)
    if not target.exists():
        raise PipelineError(f"path does not exist: {target}")

    if target.is_file():
        if target.suffix.lower() != ".sol":
            raise PipelineError(f"expected a .sol file, got: {target}")
        return [target]

    if not target.is_dir():
        raise PipelineError(f"path is neither a file nor a directory: {target}")

    root = target.resolve()
    discovered: list[Path] = []
    for candidate in sorted(root.rglob("*.sol")):
        if not candidate.is_file():
            continue
        if path_is_under_ignored_dir(
            candidate,
            root=root,
            ignore_dir_names=ignore_dir_names,
        ):
            continue
        discovered.append(candidate)
    return discovered
