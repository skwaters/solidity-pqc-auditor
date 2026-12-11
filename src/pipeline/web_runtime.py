"""Fetch the Python runtime that the website's Auditor page runs the scanner on.

The page runs the scanner in the visitor's browser under Pyodide, which is
CPython compiled to WebAssembly. The runtime is about 13 MB, so it is not kept in
the repository. The deploy workflow downloads one pinned release archive, checks
it against the SHA-256 recorded here, and unpacks only the files the page loads,
each checked against its own SHA-256. The page then loads the runtime from the
site itself and from nowhere else.

To preview the Auditor page locally, fetch the runtime once:

    python src/pipeline/web_runtime.py

To move to another Pyodide release, change the version and every checksum below
together, after reading that release's notes.

This file is run as a script by the deploy workflow, before anything is
installed, so it uses the standard library only and imports nothing from this
project.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TARGET = ROOT / "website" / "vendor" / "pyodide"

PYODIDE_VERSION = "314.0.8"
ARCHIVE_NAME = f"pyodide-core-{PYODIDE_VERSION}.tar.bz2"
ARCHIVE_URL = (
    f"https://github.com/pyodide/pyodide/releases/download/{PYODIDE_VERSION}/{ARCHIVE_NAME}"
)
ARCHIVE_SHA256 = "ff3e5f9d9bc8e98ff30b99515535fc24d375994f47a978c61975d653e162ca37"
ARCHIVE_BYTES = 6_759_200

# The files a browser needs to start Pyodide with the standard library, and the
# SHA-256 of each as it is in the archive above.
RUNTIME_FILES: dict[str, str] = {
    "pyodide.mjs": "1bb8cc14f9405aaa7cd4e00c12edd0a8539de9cc026618d6ee5a9663f367dc70",
    "pyodide.asm.mjs": "22514b8be6980e28a02c8b1d6387ce8dfe666fc4edf8d547cff5dce29ff4d972",
    "pyodide.asm.wasm": "e14d49ceca9b4a0e274ea918f3a898de2d3880b6e5573a6cfe1a2267ecc70329",
    "pyodide-lock.json": "5dc2fc119108bc148c7457dc86e7675b5c87e1cafd420b9c34c1eaef7b36c010",
    "python_stdlib.zip": "2bd3394a145bfbbe5bbc9d9d6ab9136abbb986c6fef6c142b3a2962227aa5c28",
}

# Every member of the archive sits in this one directory.
ARCHIVE_DIRECTORY = "pyodide/"
# No runtime file is near this size; a larger member is not what was pinned.
MAX_MEMBER_BYTES = 64 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 120


class WebRuntimeError(Exception):
    """Raised when the runtime cannot be fetched or is not the pinned one."""


def sha256_hex(data: bytes) -> str:
    """The SHA-256 of ``data`` in lower-case hexadecimal."""
    return hashlib.sha256(data).hexdigest()


def verify_archive(data: bytes) -> None:
    """Raise unless ``data`` is exactly the pinned release archive."""
    if len(data) != ARCHIVE_BYTES:
        raise WebRuntimeError(
            f"{ARCHIVE_NAME} is {len(data)} bytes; the pinned archive is {ARCHIVE_BYTES}"
        )
    digest = sha256_hex(data)
    if digest != ARCHIVE_SHA256:
        raise WebRuntimeError(
            f"{ARCHIVE_NAME} has SHA-256 {digest}; the pinned archive has {ARCHIVE_SHA256}"
        )


def read_runtime_files(
    archive: bytes,
    expected: dict[str, str] | None = None,
) -> dict[str, bytes]:
    """Read the runtime files out of a release archive, in memory.

    Members are matched by exact name and read as bytes. Nothing is extracted by
    path, so a member cannot be written outside the target. A wanted member must
    be a regular file with the expected SHA-256. Every other member is ignored.

    Args:
        archive: The bytes of a ``.tar.bz2`` release archive.
        expected: File name to SHA-256. Defaults to ``RUNTIME_FILES``.

    Raises:
        WebRuntimeError: The archive cannot be read, or a wanted file is missing,
            repeated, not a regular file, too large, or has another checksum.
    """
    wanted = RUNTIME_FILES if expected is None else expected
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:bz2") as opened:
            for member in opened:
                if not member.name.startswith(ARCHIVE_DIRECTORY):
                    continue
                name = member.name[len(ARCHIVE_DIRECTORY) :]
                if name not in wanted:
                    continue
                if name in files:
                    raise WebRuntimeError(f"{name} appears more than once in the archive")
                if not member.isfile():
                    raise WebRuntimeError(f"{name} is not a regular file in the archive")
                if member.size > MAX_MEMBER_BYTES:
                    raise WebRuntimeError(f"{name} is {member.size} bytes, more than allowed")
                handle = opened.extractfile(member)
                if handle is None:
                    raise WebRuntimeError(f"{name} could not be read from the archive")
                content = handle.read(MAX_MEMBER_BYTES + 1)
                digest = sha256_hex(content)
                if digest != wanted[name]:
                    raise WebRuntimeError(
                        f"{name} has SHA-256 {digest}; the pinned file has {wanted[name]}"
                    )
                files[name] = content
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise WebRuntimeError(f"the archive could not be read: {exc}") from exc
    missing = sorted(set(wanted) - set(files))
    if missing:
        raise WebRuntimeError(f"the archive does not hold: {', '.join(missing)}")
    return files


def runtime_is_current(target: Path, expected: dict[str, str] | None = None) -> bool:
    """True when ``target`` already holds every runtime file with its pinned checksum."""
    wanted = RUNTIME_FILES if expected is None else expected
    for name, digest in wanted.items():
        path = target / name
        if not path.is_file() or sha256_hex(path.read_bytes()) != digest:
            return False
    return True


def write_runtime_files(files: dict[str, bytes], target: Path) -> list[Path]:
    """Write ``files`` into ``target``, creating it, and return the paths written."""
    for name in files:
        if name in {"", ".", ".."} or "/" in name or "\\" in name or Path(name).name != name:
            raise WebRuntimeError(f"{name!r} is not a plain file name")
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in sorted(files):
        path = target / name
        path.write_bytes(files[name])
        written.append(path)
    return written


def download_archive(url: str = ARCHIVE_URL) -> bytes:
    """Download the release archive, reading no more than its pinned size plus one byte."""
    if not url.startswith("https://"):
        raise WebRuntimeError(f"refusing to download from {url}: not an https address")
    request = urllib.request.Request(url, headers={"User-Agent": "web-runtime-fetch"})
    try:
        with urllib.request.urlopen(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            data: bytes = response.read(ARCHIVE_BYTES + 1)
    except OSError as exc:
        raise WebRuntimeError(f"could not download {url}: {exc}") from exc
    return data


def install_runtime(target: Path = DEFAULT_TARGET, archive_path: Path | None = None) -> list[Path]:
    """Put the pinned runtime files into ``target`` and return their paths.

    Args:
        target: Directory the page loads the runtime from.
        archive_path: A copy of the release archive already on disk. When omitted
            the archive is downloaded.

    Raises:
        WebRuntimeError: The archive or one of its files is not the pinned one.
    """
    if archive_path is None:
        archive = download_archive()
    else:
        try:
            archive = archive_path.read_bytes()
        except OSError as exc:
            raise WebRuntimeError(f"could not read {archive_path}: {exc}") from exc
    verify_archive(archive)
    return write_runtime_files(read_runtime_files(archive), target)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch the pinned Pyodide runtime.")
    parser.add_argument(
        "--target", type=Path, default=DEFAULT_TARGET, help="Directory to put the runtime in"
    )
    parser.add_argument(
        "--archive", type=Path, default=None, help="Use this copy of the release archive"
    )
    args = parser.parse_args(argv)

    if runtime_is_current(args.target):
        print(f"Pyodide {PYODIDE_VERSION} is already in {args.target}")
        return 0
    try:
        written = install_runtime(args.target, args.archive)
    except WebRuntimeError as exc:
        print(f"error: {exc}")
        return 1
    print(f"Pyodide {PYODIDE_VERSION} written to {args.target}")
    for path in written:
        print(f"  {path.name}  {path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
