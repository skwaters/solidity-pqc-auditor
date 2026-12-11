"""Fetching the pinned browser runtime: only the pinned bytes may be installed."""

from __future__ import annotations

import ast
import io
import re
import sys
import tarfile
from pathlib import Path

import pytest

from pipeline import web_runtime
from pipeline.web_runtime import (
    ARCHIVE_BYTES,
    ARCHIVE_NAME,
    ARCHIVE_SHA256,
    ARCHIVE_URL,
    PYODIDE_VERSION,
    RUNTIME_FILES,
    WebRuntimeError,
    download_archive,
    install_runtime,
    read_runtime_files,
    runtime_is_current,
    sha256_hex,
    verify_archive,
    write_runtime_files,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

FILES = {"pyodide.mjs": b"export const loadPyodide = 1;\n", "pyodide.asm.wasm": b"\x00asm\x01"}
EXPECTED = {name: sha256_hex(content) for name, content in FILES.items()}


def _member(name: str, content: bytes) -> tuple[tarfile.TarInfo, io.BytesIO]:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    return info, io.BytesIO(content)


def _archive(members: list[tuple[tarfile.TarInfo, io.BytesIO | None]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:bz2") as archive:
        for info, content in members:
            archive.addfile(info, content)
    return buffer.getvalue()


def _good_members() -> list[tuple[tarfile.TarInfo, io.BytesIO | None]]:
    return [_member(f"pyodide/{name}", content) for name, content in FILES.items()]


@pytest.fixture
def pinned(monkeypatch: pytest.MonkeyPatch) -> bytes:
    """Pin the module to a small archive built here, so no test needs the network."""
    archive = _archive(
        [
            *_good_members(),
            _member("pyodide/python.exe", b"MZ"),
            _member("pyodide/package.json", b"{}"),
        ]
    )
    monkeypatch.setattr(web_runtime, "RUNTIME_FILES", EXPECTED)
    monkeypatch.setattr(web_runtime, "ARCHIVE_SHA256", sha256_hex(archive))
    monkeypatch.setattr(web_runtime, "ARCHIVE_BYTES", len(archive))
    return archive


# --- The pinned values ---------------------------------------------------------------


def test_pinned_values_are_well_formed() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", PYODIDE_VERSION)
    assert ARCHIVE_NAME == f"pyodide-core-{PYODIDE_VERSION}.tar.bz2"
    assert ARCHIVE_URL == (
        f"https://github.com/pyodide/pyodide/releases/download/{PYODIDE_VERSION}/{ARCHIVE_NAME}"
    )
    assert re.fullmatch(r"[0-9a-f]{64}", ARCHIVE_SHA256)
    assert ARCHIVE_BYTES > 1_000_000
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in RUNTIME_FILES.values())
    assert len(set(RUNTIME_FILES.values())) == len(RUNTIME_FILES)


def test_runtime_files_are_the_ones_the_page_loads() -> None:
    assert set(RUNTIME_FILES) == {
        "pyodide.mjs",
        "pyodide.asm.mjs",
        "pyodide.asm.wasm",
        "pyodide-lock.json",
        "python_stdlib.zip",
    }


def test_module_runs_as_a_script_with_the_standard_library_alone() -> None:
    """The deploy workflow runs this file before anything is installed."""
    source = (REPO_ROOT / "src" / "pipeline" / "web_runtime.py").read_text(encoding="utf-8")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported.add((node.module or "").split(".")[0])
    assert imported <= set(sys.stdlib_module_names)
    assert not imported & {"pipeline", "scanner", "llm", "schemas", "pydantic"}
    assert 'if __name__ == "__main__":' in source


# --- verify_archive ------------------------------------------------------------------


def test_pinned_archive_is_accepted(pinned: bytes) -> None:
    verify_archive(pinned)


def test_archive_with_one_changed_byte_is_refused(pinned: bytes) -> None:
    changed = pinned[:-1] + bytes([pinned[-1] ^ 1])
    with pytest.raises(WebRuntimeError, match="has SHA-256"):
        verify_archive(changed)


@pytest.mark.parametrize("change", ["shorter", "longer", "empty"])
def test_archive_of_another_size_is_refused(pinned: bytes, change: str) -> None:
    data = {"shorter": pinned[:-1], "longer": pinned + b"\x00", "empty": b""}[change]
    with pytest.raises(WebRuntimeError, match="bytes; the pinned archive is"):
        verify_archive(data)


def test_real_pin_refuses_other_bytes() -> None:
    with pytest.raises(WebRuntimeError):
        verify_archive(b"not the archive")
    with pytest.raises(WebRuntimeError, match="has SHA-256"):
        verify_archive(b"\x00" * ARCHIVE_BYTES)


# --- read_runtime_files --------------------------------------------------------------


def test_wanted_files_are_read_and_others_ignored() -> None:
    archive = _archive([*_good_members(), _member("pyodide/python.exe", b"MZ")])
    assert read_runtime_files(archive, EXPECTED) == FILES


def test_default_expectation_is_the_pinned_files(pinned: bytes) -> None:
    assert read_runtime_files(pinned) == FILES


def test_file_with_another_checksum_is_refused() -> None:
    members = [
        _member("pyodide/pyodide.mjs", b"export const loadPyodide = 2;\n"),
        _member("pyodide/pyodide.asm.wasm", FILES["pyodide.asm.wasm"]),
    ]
    with pytest.raises(WebRuntimeError, match="pyodide.mjs has SHA-256"):
        read_runtime_files(_archive(members), EXPECTED)


def test_missing_file_is_refused() -> None:
    archive = _archive([_member("pyodide/pyodide.mjs", FILES["pyodide.mjs"])])
    with pytest.raises(WebRuntimeError, match="does not hold: pyodide.asm.wasm"):
        read_runtime_files(archive, EXPECTED)


def test_repeated_file_is_refused() -> None:
    archive = _archive([*_good_members(), _member("pyodide/pyodide.mjs", FILES["pyodide.mjs"])])
    with pytest.raises(WebRuntimeError, match="more than once"):
        read_runtime_files(archive, EXPECTED)


@pytest.mark.parametrize(
    "kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE]
)
def test_wanted_name_that_is_not_a_regular_file_is_refused(kind: bytes) -> None:
    link = tarfile.TarInfo("pyodide/pyodide.mjs")
    link.type = kind
    link.linkname = "/etc/passwd"
    archive = _archive(
        [(link, None), _member("pyodide/pyodide.asm.wasm", FILES["pyodide.asm.wasm"])]
    )
    with pytest.raises(WebRuntimeError, match="not a regular file"):
        read_runtime_files(archive, EXPECTED)


@pytest.mark.parametrize(
    "name",
    [
        "pyodide.mjs",
        "../pyodide.mjs",
        "/pyodide/pyodide.mjs",
        "other/pyodide.mjs",
        "pyodide/sub/pyodide.mjs",
        "pyodide/../pyodide.mjs",
        "pyodide//pyodide.mjs",
        "./pyodide/pyodide.mjs",
        "PYODIDE/pyodide.mjs",
    ],
)
def test_file_outside_the_archive_directory_does_not_count(name: str) -> None:
    """Only ``pyodide/<name>`` is a runtime file; the same name elsewhere is ignored."""
    archive = _archive(
        [
            _member(name, FILES["pyodide.mjs"]),
            _member("pyodide/pyodide.asm.wasm", FILES["pyodide.asm.wasm"]),
        ]
    )
    with pytest.raises(WebRuntimeError, match="does not hold: pyodide.mjs"):
        read_runtime_files(archive, EXPECTED)


def test_oversized_file_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_runtime, "MAX_MEMBER_BYTES", len(FILES["pyodide.mjs"]) - 1)
    with pytest.raises(WebRuntimeError, match="more than allowed"):
        read_runtime_files(_archive(_good_members()), EXPECTED)


@pytest.mark.parametrize("data", [b"", b"not an archive", b"BZh91AY&SY" + b"\x00" * 64])
def test_data_that_is_not_an_archive_is_refused(data: bytes) -> None:
    with pytest.raises(WebRuntimeError, match="could not be read"):
        read_runtime_files(data, EXPECTED)


def test_truncated_archive_is_refused() -> None:
    archive = _archive(_good_members())
    with pytest.raises(WebRuntimeError):
        read_runtime_files(archive[: len(archive) // 2], EXPECTED)


# --- Writing and checking the target -------------------------------------------------------


def test_files_are_written_into_the_target(tmp_path: Path) -> None:
    target = tmp_path / "vendor" / "pyodide"
    written = write_runtime_files(FILES, target)
    assert [path.name for path in written] == sorted(FILES)
    assert {path.name: path.read_bytes() for path in target.iterdir()} == FILES


@pytest.mark.parametrize(
    "name", ["../escape.mjs", "sub/file.mjs", "/abs.mjs", "back\\slash.mjs", "", ".", ".."]
)
def test_name_that_is_not_a_plain_file_name_is_not_written(name: str, tmp_path: Path) -> None:
    target = tmp_path / "vendor"
    with pytest.raises(WebRuntimeError, match="not a plain file name"):
        write_runtime_files({"good.mjs": b"x", name: b"x"}, target)
    # Nothing is written, not even the good file, and the target is not created.
    assert not target.exists()
    assert not (tmp_path / "escape.mjs").exists()


def test_runtime_is_current_only_with_every_pinned_file(tmp_path: Path) -> None:
    assert runtime_is_current(tmp_path, EXPECTED) is False
    write_runtime_files(FILES, tmp_path)
    assert runtime_is_current(tmp_path, EXPECTED) is True
    (tmp_path / "pyodide.mjs").write_bytes(b"changed")
    assert runtime_is_current(tmp_path, EXPECTED) is False
    (tmp_path / "pyodide.mjs").unlink()
    assert runtime_is_current(tmp_path, EXPECTED) is False


def test_runtime_is_current_defaults_to_the_pinned_files(tmp_path: Path, pinned: bytes) -> None:
    write_runtime_files(FILES, tmp_path)
    assert runtime_is_current(tmp_path) is True


# --- Download and install -----------------------------------------------------------------


class _Response:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.asked_for: int | None = None

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, amount: int) -> bytes:
        self.asked_for = amount
        return self._data[:amount]


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/x.tar.bz2",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "",
        "github.com/x",
    ],
)
def test_download_refuses_an_address_that_is_not_https(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_network(*args: object, **kwargs: object) -> object:
        raise AssertionError("the network must not be used")

    monkeypatch.setattr(web_runtime.urllib.request, "urlopen", no_network)
    with pytest.raises(WebRuntimeError, match="not an https address"):
        download_archive(url)


def test_download_reads_no_more_than_the_pinned_size_plus_one(
    pinned: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    response = _Response(pinned + b"\x00" * 10_000)
    requested: list[str] = []

    def fake_urlopen(request: object, timeout: float) -> _Response:
        requested.append(request.full_url)  # type: ignore[attr-defined]
        assert timeout > 0
        return response

    monkeypatch.setattr(web_runtime.urllib.request, "urlopen", fake_urlopen)
    data = download_archive()
    assert requested == [ARCHIVE_URL]
    assert response.asked_for == len(pinned) + 1
    assert len(data) == len(pinned) + 1
    with pytest.raises(WebRuntimeError, match="bytes; the pinned archive is"):
        verify_archive(data)


def test_download_failure_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def failing(*args: object, **kwargs: object) -> object:
        raise OSError("network is unreachable")

    monkeypatch.setattr(web_runtime.urllib.request, "urlopen", failing)
    with pytest.raises(WebRuntimeError, match="could not download"):
        download_archive()


def test_install_from_a_local_copy_of_the_pinned_archive(pinned: bytes, tmp_path: Path) -> None:
    copy = tmp_path / "archive.tar.bz2"
    copy.write_bytes(pinned)
    target = tmp_path / "target"
    written = install_runtime(target, copy)
    assert sorted(path.name for path in written) == sorted(FILES)
    assert runtime_is_current(target) is True
    assert not (target / "python.exe").exists()


def test_install_downloads_when_no_copy_is_given(
    pinned: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(web_runtime.urllib.request, "urlopen", lambda *a, **k: _Response(pinned))
    install_runtime(tmp_path / "target")
    assert runtime_is_current(tmp_path / "target") is True


def test_install_writes_nothing_when_the_archive_is_not_the_pinned_one(
    pinned: bytes, tmp_path: Path
) -> None:
    copy = tmp_path / "archive.tar.bz2"
    copy.write_bytes(_archive(_good_members()))
    target = tmp_path / "target"
    with pytest.raises(WebRuntimeError):
        install_runtime(target, copy)
    assert not target.exists()


def test_install_writes_nothing_when_a_file_in_the_archive_is_wrong(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The archive checksum passes but a file inside does not match its own."""
    archive = _archive(_good_members())
    monkeypatch.setattr(web_runtime, "ARCHIVE_SHA256", sha256_hex(archive))
    monkeypatch.setattr(web_runtime, "ARCHIVE_BYTES", len(archive))
    monkeypatch.setattr(web_runtime, "RUNTIME_FILES", {**EXPECTED, "pyodide.mjs": "0" * 64})
    copy = tmp_path / "archive.tar.bz2"
    copy.write_bytes(archive)
    with pytest.raises(WebRuntimeError, match="pyodide.mjs has SHA-256"):
        install_runtime(tmp_path / "target", copy)
    assert not (tmp_path / "target").exists()


def test_install_reports_an_unreadable_copy(tmp_path: Path) -> None:
    with pytest.raises(WebRuntimeError, match="could not read"):
        install_runtime(tmp_path / "target", tmp_path / "absent.tar.bz2")


# --- Command line ------------------------------------------------------------------------


def test_main_installs_then_reports_the_runtime_as_current(
    pinned: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    copy = tmp_path / "archive.tar.bz2"
    copy.write_bytes(pinned)
    target = tmp_path / "target"
    assert web_runtime.main(["--target", str(target), "--archive", str(copy)]) == 0
    assert "written to" in capsys.readouterr().out
    # A second run finds the files in place and does not need the archive.
    assert web_runtime.main(["--target", str(target), "--archive", str(tmp_path / "gone")]) == 0
    assert "already in" in capsys.readouterr().out


def test_main_fails_on_an_archive_that_is_not_the_pinned_one(
    pinned: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    copy = tmp_path / "archive.tar.bz2"
    copy.write_bytes(b"something else")
    target = tmp_path / "target"
    assert web_runtime.main(["--target", str(target), "--archive", str(copy)]) == 1
    assert "error:" in capsys.readouterr().out
    assert not target.exists()


def test_runtime_is_not_committed() -> None:
    import subprocess

    tracked = subprocess.run(
        ["git", "ls-files", "website/vendor"], cwd=REPO_ROOT, capture_output=True, text=True
    )
    assert tracked.stdout.strip() == ""
    ignored = subprocess.run(
        ["git", "check-ignore", "--no-index", "website/vendor/pyodide/pyodide.mjs"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert ignored.returncode == 0
