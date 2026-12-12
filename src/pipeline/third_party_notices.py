"""Write ``THIRD_PARTY_NOTICES.md`` for the files copied from other projects.

The repository vendors upstream Solidity files as scanner inputs: the tracked
corpus, the held-out benchmark, the untouched benchmark split, and the golden
fixtures and website samples that are copies of corpus files. Each keeps its own
licence. This module lists every such file with its upstream repository, pinned
commit and licence, and checks that the licence texts are in the repository.

The website also serves font files from ``website/fonts``. Each is recorded with its
digest, where it was fetched from, and the licence text served beside it.

Inputs, all committed:

* ``corpus/tracked_manifest.json`` and ``corpus/upstream_pins.json``
* ``evals/heldout_dataset/manifest.json`` and ``evals/untouched_dataset/manifest.json``
* ``third_party/licenses.json``, which records the licence files copied from each
  upstream at its pinned commit, the standard licence texts, and the website's fonts

Regenerate the notices after adding or removing a vendored file or a font:

    python -m pipeline.third_party_notices

No network access and no model call is made here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import Field, ValidationError, field_validator, model_validator

from schemas.audit_schema import StrictAuditModel

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "THIRD_PARTY_NOTICES.md"
LICENCE_DIR = PurePosixPath("third_party/licenses")
LICENCE_MANIFEST = PurePosixPath("third_party/licenses.json")
HELDOUT_DIR = PurePosixPath("evals/heldout_dataset")
UNTOUCHED_DIR = PurePosixPath("evals/untouched_dataset")
# Benchmark directories; each has a ``manifest.json`` and a ``sources`` directory.
BENCHMARK_DIRS = (HELDOUT_DIR, UNTOUCHED_DIR)
CORPUS_DIR = PurePosixPath("corpus")
# Font files the website serves, each beside the text of its licence.
FONT_DIR = PurePosixPath("website/fonts")
# Directories whose files may be copies of a corpus source or written for the project.
FIXTURE_DIRS = (PurePosixPath("evals/golden_dataset"), PurePosixPath("website/samples"))
# Every directory that holds Solidity files; each file in them must be accounted for.
VENDORED_DIRS = (
    PurePosixPath("corpus/sources"),
    *(directory / "sources" for directory in BENCHMARK_DIRS),
    *FIXTURE_DIRS,
)

_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_REPOSITORY = re.compile(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_FONT_FILE = re.compile(r"[a-z0-9][a-z0-9-]*\.woff2")
_FONT_LICENCE_FILE = re.compile(r"[a-z0-9][a-z0-9-]*-OFL\.txt")
_FONT_SOURCE = re.compile(r"https://fonts\.gstatic\.com/s/[a-z0-9]+/v[0-9]+/[A-Za-z0-9_-]+\.woff2")
_FONT_LICENCE_SOURCE = re.compile(
    r"https://raw\.githubusercontent\.com/google/fonts/[0-9a-f]{40}/ofl/[a-z0-9]+/OFL\.txt"
)
_SPDX_LINE = re.compile(r"SPDX-License-Identifier:[ \t]*([^\r\n*]+)")

# Licence names as upstream headers and manifests spell them, mapped to SPDX ids.
_LICENCE_ALIASES: dict[str, tuple[str, ...]] = {
    "MIT": ("MIT",),
    "Apache-2.0": ("Apache-2.0",),
    "Apache 2.0": ("Apache-2.0",),
    "Apache 2": ("Apache-2.0",),
    "BSD-3-Clause": ("BSD-3-Clause",),
    "LGPL-3.0-only": ("LGPL-3.0-only",),
    "MIT OR Apache-2.0": ("MIT", "Apache-2.0"),
    "MIT AND Apache-2.0": ("MIT", "Apache-2.0"),
}
# LGPL-3.0 is written as additions to GPL-3.0, so its text is needed too.
_REQUIRED_WITH: dict[str, tuple[str, ...]] = {"LGPL-3.0-only": ("GPL-3.0-only",)}
# Licences that ask for more than keeping the notice; each use is listed by file.
COPYLEFT_IDS = frozenset({"LGPL-3.0-only", "GPL-3.0-only"})


class ThirdPartyError(ValueError):
    """Raised when a vendored file or a licence text cannot be accounted for."""


def _validate_relative_path(value: str) -> str:
    path = PurePosixPath(value)
    if not value.strip() or path.is_absolute() or ".." in path.parts:
        raise ValueError("path must be relative and stay inside third_party/licenses")
    return value


def _validate_sha256(value: str) -> str:
    if _SHA256.fullmatch(value) is None:
        raise ValueError("sha256 must be a 64-character lowercase hex digest")
    return value


class LicenceFile(StrictAuditModel):
    """One licence or notice file copied from an upstream repository."""

    path: str = Field(..., min_length=1)
    sha256: str

    _path = field_validator("path")(_validate_relative_path)
    _sha256 = field_validator("sha256")(_validate_sha256)


class UpstreamLicences(StrictAuditModel):
    """The licence files an upstream repository has at one commit.

    ``files`` is empty when the repository has no licence file at that commit. The
    vendored file's own header is then the only licence statement.

    ``note`` is set when the repository's licence file names a different licence
    from the header of the copied file. It says what differs.
    """

    repository: str
    commit: str
    files: list[LicenceFile] = Field(default_factory=list)
    note: str | None = None

    @field_validator("note")
    @classmethod
    def _note_is_not_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("note must not be blank")
        return value

    @field_validator("repository")
    @classmethod
    def _repository_is_a_github_path(cls, value: str) -> str:
        if _REPOSITORY.fullmatch(value) is None:
            raise ValueError("repository must look like github.com/owner/name")
        return value

    @field_validator("commit")
    @classmethod
    def _commit_is_a_full_hash(cls, value: str) -> str:
        if _COMMIT.fullmatch(value) is None:
            raise ValueError("commit must be a 40-character lowercase hex hash")
        return value

    @model_validator(mode="after")
    def _files_are_distinct(self) -> UpstreamLicences:
        paths = [item.path for item in self.files]
        if len(set(paths)) != len(paths):
            raise ValueError(f"a licence file of {self.repository} is listed twice")
        return self

    @property
    def key(self) -> tuple[str, str]:
        return (self.repository.lower(), self.commit)


class StandardLicence(StrictAuditModel):
    """The standard text of one licence, from the SPDX licence list."""

    spdx_id: str = Field(..., min_length=1)
    path: str = Field(..., min_length=1)
    sha256: str

    _path = field_validator("path")(_validate_relative_path)
    _sha256 = field_validator("sha256")(_validate_sha256)

    @field_validator("spdx_id")
    @classmethod
    def _id_is_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("spdx_id must not be blank")
        return value


class WebFont(StrictAuditModel):
    """One font file the website serves, and the licence text served beside it.

    Attributes:
        family: The family name the stylesheet uses for the file.
        path: The font's file name under ``website/fonts``.
        sha256: The digest of the font file.
        source: The address the font file was fetched from.
        licence: The font's licence, as an SPDX identifier.
        licence_path: The licence text's file name under ``website/fonts``.
        licence_sha256: The digest of the licence text.
        licence_source: The address the licence text was fetched from, at a pinned commit.
    """

    family: str = Field(..., min_length=1)
    path: str
    sha256: str
    source: str
    licence: Literal["OFL-1.1"]
    licence_path: str
    licence_sha256: str
    licence_source: str

    _sha256 = field_validator("sha256", "licence_sha256")(_validate_sha256)

    @field_validator("family")
    @classmethod
    def _family_is_a_plain_name(cls, value: str) -> str:
        if re.fullmatch(r"[A-Za-z0-9]+( [A-Za-z0-9]+)*", value) is None:
            raise ValueError("family must be words of letters and digits, single-spaced")
        return value

    @field_validator("path")
    @classmethod
    def _path_is_a_font_file_name(cls, value: str) -> str:
        if _FONT_FILE.fullmatch(value) is None:
            raise ValueError("path must be a lowercase .woff2 file name with no directory")
        return value

    @field_validator("licence_path")
    @classmethod
    def _licence_path_is_a_text_file_name(cls, value: str) -> str:
        if _FONT_LICENCE_FILE.fullmatch(value) is None:
            raise ValueError("licence_path must be a file name ending -OFL.txt, no directory")
        return value

    @field_validator("source")
    @classmethod
    def _source_is_a_google_fonts_file(cls, value: str) -> str:
        if _FONT_SOURCE.fullmatch(value) is None:
            raise ValueError("source must be a .woff2 address on https://fonts.gstatic.com/s/")
        return value

    @field_validator("licence_source")
    @classmethod
    def _licence_source_is_pinned(cls, value: str) -> str:
        if _FONT_LICENCE_SOURCE.fullmatch(value) is None:
            raise ValueError("licence_source must be an OFL.txt in google/fonts at a full commit")
        return value


class LicenceManifest(StrictAuditModel):
    """Every licence text kept under ``third_party/licenses``, and the website's fonts."""

    spdx_list_version: str = Field(..., min_length=1)
    standard: list[StandardLicence] = Field(..., min_length=1)
    upstreams: list[UpstreamLicences] = Field(..., min_length=1)
    fonts: list[WebFont] = Field(default_factory=list)

    @model_validator(mode="after")
    def _fonts_are_distinct(self) -> LicenceManifest:
        for label, values in (
            ("family", [item.family.lower() for item in self.fonts]),
            ("file", [item.path for item in self.fonts]),
            ("licence text", [item.licence_path for item in self.fonts]),
        ):
            if len(set(values)) != len(values):
                raise ValueError(f"a font {label} is listed twice")
        return self

    @model_validator(mode="after")
    def _entries_are_distinct(self) -> LicenceManifest:
        ids = [item.spdx_id for item in self.standard]
        if len(set(ids)) != len(ids):
            raise ValueError("a standard licence is listed twice")
        keys = [item.key for item in self.upstreams]
        if len(set(keys)) != len(keys):
            raise ValueError("an upstream repository and commit is listed twice")
        paths = [item.path for item in self.standard]
        paths += [item.path for upstream in self.upstreams for item in upstream.files]
        if len(set(paths)) != len(paths):
            raise ValueError("a licence file path is listed twice")
        return self

    def standard_ids(self) -> set[str]:
        return {item.spdx_id for item in self.standard}

    def upstream(self, repository: str, commit: str) -> UpstreamLicences | None:
        key = (repository.lower(), commit)
        return next((item for item in self.upstreams if item.key == key), None)


@dataclass(frozen=True)
class VendoredFile:
    """One Solidity file copied from an upstream repository.

    Attributes:
        path: Where the copy is stored, relative to the repository root.
        repository: The upstream, as ``github.com/owner/name``.
        commit: The upstream commit the copy was taken from.
        licence: The licence as the file or its manifest entry names it.
    """

    path: str
    repository: str
    commit: str
    licence: str

    @property
    def spdx_ids(self) -> tuple[str, ...]:
        return normalise_licence(self.licence)


@dataclass(frozen=True)
class Inventory:
    """Every Solidity file in the vendored directories, by where it came from."""

    vendored: tuple[VendoredFile, ...]
    project_written: tuple[str, ...]


def normalise_licence(name: str) -> tuple[str, ...]:
    """Return the SPDX identifiers behind a licence name from a header or manifest."""
    ids = _LICENCE_ALIASES.get(" ".join(name.split()))
    if ids is None:
        raise ThirdPartyError(f"unknown licence name: {name!r}")
    return ids


def header_licence(text: str) -> str | None:
    """The licence named by the first SPDX line of a source file, if it has one."""
    match = _SPDX_LINE.search(text)
    return match.group(1).strip() if match else None


def load_licence_manifest(root: Path = ROOT) -> LicenceManifest:
    """Read and validate ``third_party/licenses.json``."""
    path = root / LICENCE_MANIFEST
    try:
        return LicenceManifest.model_validate_json(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ThirdPartyError(f"cannot read {path}: {exc}") from exc
    except ValidationError as exc:
        raise ThirdPartyError(f"invalid licence manifest {path}: {exc}") from exc


def _read_json(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ThirdPartyError(f"cannot read {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ThirdPartyError(f"{path} must hold a JSON object")
    return payload


def _records(payload: dict[str, object], key: str, path: Path) -> list[dict[str, object]]:
    records = payload.get(key)
    if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
        raise ThirdPartyError(f"{path} must hold a list of objects under {key!r}")
    return records


def _text(record: dict[str, object], key: str, where: str) -> str:
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ThirdPartyError(f"{where} has no {key!r}")
    return value


def _repository_of(location: str) -> str:
    """Turn ``https://github.com/owner/name`` into ``github.com/owner/name``."""
    repository = location.removeprefix("https://").removeprefix("http://").rstrip("/")
    if _REPOSITORY.fullmatch(repository) is None:
        raise ThirdPartyError(f"not a GitHub repository location: {location!r}")
    return repository


def heldout_files(root: Path = ROOT) -> list[VendoredFile]:
    """Every source of every benchmark directory, and every file such a source imports."""
    return [item for directory in BENCHMARK_DIRS for item in benchmark_files(directory, root)]


def benchmark_files(directory: PurePosixPath, root: Path = ROOT) -> list[VendoredFile]:
    """Every source that one benchmark manifest lists, and every file a source imports."""
    manifest_path = root / directory / "manifest.json"
    files: list[VendoredFile] = []
    for source in _records(_read_json(manifest_path), "sources", manifest_path):
        where = f"{directory.name} source {source.get('source_id')!r}"
        repository = _repository_of(_text(source, "repository", where))
        commit = _text(source, "commit", where)
        entries = [source]
        imports = source.get("imports", [])
        if isinstance(imports, list):
            entries += [item for item in imports if isinstance(item, dict)]
        for entry in entries:
            files.append(
                VendoredFile(
                    path=(directory / _text(entry, "local_path", where)).as_posix(),
                    repository=repository,
                    commit=commit,
                    licence=_text(entry, "license", where),
                )
            )
    return files


def corpus_files(root: Path = ROOT) -> list[VendoredFile]:
    """Every tracked corpus file that is pinned to an upstream commit."""
    manifest_path = root / CORPUS_DIR / "tracked_manifest.json"
    pins_path = root / CORPUS_DIR / "upstream_pins.json"
    locations = {
        _text(entry, "corpus_id", "tracked entry"): _text(entry, "public_location", "tracked entry")
        for entry in _records(_read_json(manifest_path), "entries", manifest_path)
    }
    files: list[VendoredFile] = []
    for pin in _records(_read_json(pins_path), "pins", pins_path):
        if pin.get("pinned") is not True:
            continue
        corpus_id = _text(pin, "corpus_id", "corpus pin")
        where = f"corpus pin {corpus_id!r}"
        if corpus_id not in locations:
            raise ThirdPartyError(f"{where} is not in the tracked manifest")
        path = (CORPUS_DIR / _text(pin, "local_path", where)).as_posix()
        try:
            licence = header_licence((root / path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise ThirdPartyError(f"cannot read {path}: {exc}") from exc
        if licence is None:
            raise ThirdPartyError(f"{path} has no SPDX licence line")
        files.append(
            VendoredFile(
                path=path,
                repository=_repository_of(locations[corpus_id]),
                commit=_text(pin, "commit", where),
                licence=licence,
            )
        )
    return files


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_inventory(root: Path = ROOT) -> Inventory:
    """Account for every Solidity file in the vendored directories.

    A golden fixture or website sample that is byte-identical to a corpus file is a
    copy of that upstream file. Any other fixture or sample was written for this
    project. A file in the corpus or a benchmark source directory must be listed in
    its manifest.
    """
    vendored = corpus_files(root) + heldout_files(root)
    by_digest: dict[str, VendoredFile] = {}
    for item in vendored:
        path = root / item.path
        if not path.is_file():
            raise ThirdPartyError(f"listed file is missing: {item.path}")
        by_digest.setdefault(_digest(path), item)

    project_written: list[str] = []
    for directory in FIXTURE_DIRS:
        for path in sorted((root / directory).glob("*.sol")):
            relative = path.relative_to(root).as_posix()
            original = by_digest.get(_digest(path))
            if original is None:
                project_written.append(relative)
            else:
                vendored.append(
                    VendoredFile(relative, original.repository, original.commit, original.licence)
                )

    listed = {item.path for item in vendored} | set(project_written)
    if len(listed) != len(vendored) + len(project_written):
        raise ThirdPartyError("a vendored file is listed twice")
    for directory in VENDORED_DIRS:
        for path in sorted((root / directory).rglob("*.sol")):
            relative = path.relative_to(root).as_posix()
            if relative not in listed:
                raise ThirdPartyError(f"{relative} is not listed in any manifest")
    return Inventory(
        vendored=tuple(sorted(vendored, key=lambda item: item.path)),
        project_written=tuple(sorted(project_written)),
    )


def required_standard_ids(inventory: Inventory) -> set[str]:
    """Every licence identifier whose standard text the repository must hold."""
    ids = {spdx_id for item in inventory.vendored for spdx_id in item.spdx_ids}
    for spdx_id in sorted(ids):
        ids.update(_REQUIRED_WITH.get(spdx_id, ()))
    return ids


def check_licence_texts(inventory: Inventory, manifest: LicenceManifest, root: Path = ROOT) -> None:
    """Raise unless every needed licence text is recorded, present and unchanged."""
    missing = required_standard_ids(inventory) - manifest.standard_ids()
    if missing:
        raise ThirdPartyError(f"no standard licence text for: {', '.join(sorted(missing))}")
    used = {(item.repository.lower(), item.commit) for item in inventory.vendored}
    recorded = {upstream.key for upstream in manifest.upstreams}
    for repository, commit in sorted(used - recorded):
        raise ThirdPartyError(f"no licence record for {repository} at {commit}")
    for repository, commit in sorted(recorded - used):
        raise ThirdPartyError(f"licence record for {repository} at {commit} matches no file")
    entries: list[tuple[str, str]] = [(item.path, item.sha256) for item in manifest.standard]
    entries += [(item.path, item.sha256) for up in manifest.upstreams for item in up.files]
    for relative, expected in entries:
        path = root / LICENCE_DIR / relative
        if not path.is_file():
            raise ThirdPartyError(f"licence file is missing: {LICENCE_DIR / relative}")
        if _digest(path) != expected:
            raise ThirdPartyError(f"sha256 mismatch for {LICENCE_DIR / relative}")
    on_disk = {
        path.relative_to(root / LICENCE_DIR).as_posix()
        for path in (root / LICENCE_DIR).rglob("*")
        if path.is_file()
    }
    unlisted = on_disk - {relative for relative, _ in entries}
    if unlisted:
        raise ThirdPartyError(f"licence file is not recorded: {sorted(unlisted)[0]}")


def check_fonts(manifest: LicenceManifest, root: Path = ROOT) -> None:
    """Raise unless every served font and its licence text is recorded and unchanged."""
    entries: list[tuple[str, str, str]] = []
    for font in manifest.fonts:
        entries.append((font.path, font.sha256, "font file"))
        entries.append((font.licence_path, font.licence_sha256, "font licence text"))
    for name, expected, kind in entries:
        path = root / FONT_DIR / name
        if not path.is_file():
            raise ThirdPartyError(f"{kind} is missing: {FONT_DIR / name}")
        if _digest(path) != expected:
            raise ThirdPartyError(f"sha256 mismatch for {FONT_DIR / name}")
    directory = root / FONT_DIR
    on_disk = {
        path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file()
    }
    unlisted = on_disk - {name for name, _, _ in entries}
    if unlisted:
        raise ThirdPartyError(f"font file is not recorded: {FONT_DIR / sorted(unlisted)[0]}")


def _link(path: PurePosixPath | str) -> str:
    return f"[`{path}`]({path})"


def _font_lines(manifest: LicenceManifest) -> list[str]:
    """The section on the fonts the website serves."""
    if not manifest.fonts:
        return ["None."]
    lines = [
        f"The website serves {len(manifest.fonts)} font files from "
        f"[`{FONT_DIR}`]({FONT_DIR}), so that a page asks no other site for anything. "
        "Each file is the Latin subset as Google Fonts serves it, fetched from the address "
        "shown and not changed. The fonts are under the SIL Open Font License 1.1 and the "
        "project's MIT licence does not apply to them. Each licence text carries the font's "
        "copyright notice and is served beside the font.",
        "",
        "| Family | Font file | Licence | Licence text | Fetched from |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for font in sorted(manifest.fonts, key=lambda item: item.path):
        lines.append(
            f"| {font.family} | {_link(FONT_DIR / font.path)} | {font.licence} "
            f"| {_link(FONT_DIR / font.licence_path)} | <{font.source}> |"
        )
    lines += ["", "The licence texts were fetched from:", ""]
    lines += [
        f"- {font.family}: <{font.licence_source}>"
        for font in sorted(manifest.fonts, key=lambda item: item.path)
    ]
    return lines


def _licence_label(item: VendoredFile) -> str:
    """Name the licences of a file: "and" when its header says both apply, else "or"."""
    both_apply = " AND " in " ".join(item.licence.split())
    return (" and " if both_apply else " or ").join(item.spdx_ids)


def _upstream_rows(inventory: Inventory, manifest: LicenceManifest) -> list[str]:
    groups: dict[tuple[str, str], list[VendoredFile]] = {}
    for item in inventory.vendored:
        groups.setdefault((item.repository.lower(), item.commit), []).append(item)
    rows: list[str] = []
    for key in sorted(groups):
        items = groups[key]
        record = manifest.upstream(*key)
        files = record.files if record is not None else []
        texts = ", ".join(_link(LICENCE_DIR / item.path) for item in files)
        licences = ", ".join(sorted({_licence_label(item) for item in items}))
        repository = items[0].repository
        rows.append(
            f"| [{repository.removeprefix('github.com/')}](https://{repository}) "
            f"| `{key[1]}` | {licences} | {len(items)} "
            f"| {texts or 'None at this commit'} |"
        )
    return rows


def _difference_lines(inventory: Inventory, manifest: LicenceManifest) -> list[str]:
    """One paragraph for each upstream whose licence file and file headers disagree."""
    noted = [upstream for upstream in manifest.upstreams if upstream.note is not None]
    if not noted:
        return ["None."]
    lines = [
        "For these upstreams the licence file at the repository root names a different "
        "licence from the header of the copied file. This project relies on the header, "
        "which is the licence statement for that file.",
        "",
    ]
    for upstream in sorted(noted, key=lambda item: item.key):
        files = [item for item in inventory.vendored if _key(item) == upstream.key]
        paths = ", ".join(f"`{item.path}`" for item in files)
        name = upstream.repository.removeprefix("github.com/")
        lines.append(f"- **{name}**: {upstream.note} Copied: {paths}.")
    return lines


def _key(item: VendoredFile) -> tuple[str, str]:
    return (item.repository.lower(), item.commit)


def render_notices(inventory: Inventory, manifest: LicenceManifest) -> str:
    """Render the notices document as Markdown."""
    standard = {item.spdx_id: item for item in manifest.standard}
    counts: dict[str, int] = {}
    for item in inventory.vendored:
        for spdx_id in item.spdx_ids:
            counts[spdx_id] = counts.get(spdx_id, 0) + 1
    upstream_count = len({(item.repository.lower(), item.commit) for item in inventory.vendored})

    lines = [
        "# Third-party notices",
        "",
        "<!-- Generated by `python -m pipeline.third_party_notices`. Do not edit by hand. -->",
        "",
        "The MIT licence in [`LICENSE`](LICENSE) covers the code, tests and documents written "
        "for this project.",
        "",
        f"The repository also holds {len(inventory.vendored)} copies of Solidity files from "
        f"{upstream_count} upstream revisions. They are inputs for the scanner: the tracked "
        "corpus, the held-out benchmark, the untouched benchmark split, and the golden "
        "fixtures and website samples that are copies of corpus files. Each copy is "
        "unmodified, keeps its own licence header, and stays under its own licence. The "
        "project's MIT licence does not apply to them.",
        "",
        "## Licences of the copied files",
        "",
        "| Licence | Copied files | Standard text |",
        "| :--- | ---: | :--- |",
    ]
    for spdx_id in sorted(required_standard_ids(inventory)):
        count = str(counts[spdx_id]) if spdx_id in counts else "0"
        lines.append(f"| {spdx_id} | {count} | {_link(LICENCE_DIR / standard[spdx_id].path)} |")
    lines += [
        "",
        "A file that names two licences, as a choice or together, is counted under both. "
        "LGPL-3.0 is written as a set of additions to GPL-3.0, so the GPL-3.0 text is "
        "included although no file is "
        f"under it alone. The standard texts come from the SPDX licence list, version "
        f"{manifest.spdx_list_version}.",
        "",
        "## Files under a copyleft licence",
        "",
    ]
    copyleft = [item for item in inventory.vendored if COPYLEFT_IDS.intersection(item.spdx_ids)]
    if copyleft:
        lines += [
            "These files are redistributed unmodified, with their source at the path shown.",
            "",
            "| File | Licence | Upstream | Commit |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for item in copyleft:
            lines.append(
                f"| {_link(item.path)} | {_licence_label(item)} "
                f"| [{item.repository.removeprefix('github.com/')}](https://{item.repository}) "
                f"| `{item.commit}` |"
            )
    else:
        lines.append("None.")
    lines += [
        "",
        "## Upstream sources",
        "",
        "The last column links to the licence and notice files copied from the upstream "
        "repository at the pinned commit. Where an upstream has none at that commit, the "
        "licence named in the file's own header applies, with the standard text above.",
        "",
        "| Upstream | Commit | Licence | Copied files | Upstream licence files |",
        "| :--- | :--- | :--- | ---: | :--- |",
        *_upstream_rows(inventory, manifest),
        "",
        "## Where the repository licence differs from the file header",
        "",
        *_difference_lines(inventory, manifest),
        "",
        "## Copied files",
        "",
        "| File | Licence | Upstream |",
        "| :--- | :--- | :--- |",
    ]
    for item in inventory.vendored:
        lines.append(
            f"| `{item.path}` | {_licence_label(item)} "
            f"| {item.repository.removeprefix('github.com/')} |"
        )
    lines += [
        "",
        "## Fixtures written for this project",
        "",
        "These Solidity files were written for this project and are covered by "
        "[`LICENSE`](LICENSE). Some are named after the upstream contract whose pattern they "
        "imitate, but they are not copies of it.",
        "",
        *[f"- `{path}`" for path in inventory.project_written],
        "",
        "## Fonts the website serves",
        "",
        *_font_lines(manifest),
        "",
    ]
    return "\n".join(lines)


def build_notices(root: Path = ROOT) -> str:
    """Build the notices from the committed manifests, after checking the licence texts."""
    inventory = build_inventory(root)
    manifest = load_licence_manifest(root)
    check_licence_texts(inventory, manifest, root)
    check_fonts(manifest, root)
    return render_notices(inventory, manifest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write THIRD_PARTY_NOTICES.md.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Where to write")
    args = parser.parse_args(argv)

    inventory = build_inventory()
    manifest = load_licence_manifest()
    check_licence_texts(inventory, manifest)
    check_fonts(manifest)
    args.output.write_text(render_notices(inventory, manifest), encoding="utf-8")
    print(f"Wrote {args.output}")
    print(f"  {len(inventory.vendored)} copied files, {len(manifest.upstreams)} upstream revisions")
    print(f"  {len(inventory.project_written)} fixtures written for this project")
    print(f"  {len(manifest.fonts)} font files served by the website")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
