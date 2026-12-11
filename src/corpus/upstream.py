"""Where a stored finding lives upstream, and the counts per package.

A tracked source is one file copied from a public repository at a recorded commit.
The models here say which repository, path, tag and commit that is, build the address
of one line of it, and hold the per-package summary the Findings page shows.

Addresses are published on a web page, so they are built from checked parts only: a
GitHub repository address, a 40-character commit and a relative path made of plain
name characters. Anything else is refused when the index is built or loaded.
"""

from __future__ import annotations

import re

from pydantic import Field, field_validator, model_validator

from schemas.audit_schema import PrimitiveType, StrictAuditModel

MAX_UPSTREAM_PATH_CHARS = 512
MAX_TAG_CHARS = 200
LOCAL_PACKAGE = "Local fixture"

_OWNER = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}"
_REPOSITORY_NAME = r"[A-Za-z0-9._-]{1,100}"
_SEGMENT = r"[A-Za-z0-9._@+-]+"
_LINE = r"[1-9][0-9]*"

_REPOSITORY_PATTERN = re.compile(rf"https://github\.com/({_OWNER})/({_REPOSITORY_NAME})")
_COMMIT_PATTERN = re.compile(r"[0-9a-f]{40}")
_SEGMENT_PATTERN = re.compile(_SEGMENT)
_TAG_PATTERN = re.compile(r"[A-Za-z0-9._@+/-]+")
_LINE_URL_PATTERN = re.compile(
    rf"(https://github\.com/{_OWNER}/{_REPOSITORY_NAME})"
    rf"/blob/([0-9a-f]{{40}})/({_SEGMENT}(?:/{_SEGMENT})*)#L({_LINE})"
)
_DOT_NAMES = frozenset({".", ".."})


def repository_package(repository: str) -> str:
    """Return ``owner/name`` for a GitHub repository address.

    Raises:
        ValueError: The address is not ``https://github.com/<owner>/<name>``.
    """
    match = _REPOSITORY_PATTERN.fullmatch(repository)
    if match is None:
        raise ValueError("repository must be https://github.com/<owner>/<name>")
    owner, name = match.group(1), match.group(2)
    if name in _DOT_NAMES or name.endswith(".git"):
        raise ValueError("repository name must be the plain name, without .git")
    return f"{owner}/{name}"


def check_commit(commit: str) -> str:
    """Return a full lowercase commit id, or raise ``ValueError``."""
    if _COMMIT_PATTERN.fullmatch(commit) is None:
        raise ValueError("commit must be 40 lowercase hexadecimal characters")
    return commit


def check_upstream_path(path: str) -> str:
    """Return a relative file path made of plain name characters, or raise ``ValueError``."""
    if not path or len(path) > MAX_UPSTREAM_PATH_CHARS:
        raise ValueError(f"path must hold 1 to {MAX_UPSTREAM_PATH_CHARS} characters")
    for segment in path.split("/"):
        if segment in _DOT_NAMES or _SEGMENT_PATTERN.fullmatch(segment) is None:
            raise ValueError("path must be relative and made of plain name characters")
    return path


def upstream_line_url(repository: str, commit: str, path: str, line_number: int) -> str:
    """Return the address of one line of a file at a commit.

    Raises:
        ValueError: A part is not in the accepted form, or the line is below 1.
    """
    repository_package(repository)
    check_commit(commit)
    check_upstream_path(path)
    if isinstance(line_number, bool) or not isinstance(line_number, int) or line_number < 1:
        raise ValueError("line number must be a whole number from 1")
    return f"{repository}/blob/{commit}/{path}#L{line_number}"


def split_upstream_line_url(url: str) -> tuple[str, str, str, int]:
    """Return the repository, commit, path and line an address names.

    Raises:
        ValueError: The address is not one that ``upstream_line_url`` builds.
    """
    match = _LINE_URL_PATTERN.fullmatch(url)
    if match is None:
        raise ValueError("not an upstream line address")
    repository, commit, path, line = match.groups()
    repository_package(repository)
    check_upstream_path(path)
    return repository, commit, path, int(line)


class UpstreamSource(StrictAuditModel):
    """The public file a tracked source was copied from."""

    repository: str
    path: str
    tag: str = Field(..., min_length=1, max_length=MAX_TAG_CHARS)
    commit: str

    @field_validator("repository")
    @classmethod
    def _repository_is_a_github_address(cls, value: str) -> str:
        repository_package(value)
        return value

    @field_validator("path")
    @classmethod
    def _path_is_plain_and_relative(cls, value: str) -> str:
        return check_upstream_path(value)

    @field_validator("commit")
    @classmethod
    def _commit_is_a_full_id(cls, value: str) -> str:
        return check_commit(value)

    @field_validator("tag")
    @classmethod
    def _tag_is_plain_text(cls, value: str) -> str:
        if _TAG_PATTERN.fullmatch(value) is None:
            raise ValueError("tag must be made of plain name characters")
        return value

    @property
    def package(self) -> str:
        """The repository as ``owner/name``."""
        return repository_package(self.repository)

    def line_url(self, line_number: int) -> str:
        """Return the address of one line of this file at its commit."""
        return upstream_line_url(self.repository, self.commit, self.path, line_number)


class KindTotal(StrictAuditModel):
    """One sink kind that has stored findings, with its title and total."""

    kind: PrimitiveType
    title: str = Field(..., min_length=1)
    finding_count: int = Field(..., ge=1)

    @field_validator("title")
    @classmethod
    def _title_is_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("title must not be blank")
        return value


class PackageRow(StrictAuditModel):
    """Stored findings for the tracked sources that come from one repository.

    ``findings_by_kind`` lists only the kinds that were found. A row with no
    ``repository`` holds the sources that have no upstream file.
    """

    package: str = Field(..., min_length=1)
    repository: str | None = None
    source_count: int = Field(..., ge=1)
    sources_without_named_sinks: int = Field(..., ge=0)
    finding_count: int = Field(..., ge=0)
    findings_by_kind: dict[PrimitiveType, int] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _counts_agree(self) -> PackageRow:
        if self.repository is None:
            if self.package != LOCAL_PACKAGE:
                raise ValueError(f"a row with no repository must be named {LOCAL_PACKAGE!r}")
        elif self.package != repository_package(self.repository):
            raise ValueError("package must be the owner and name of its repository")
        if self.sources_without_named_sinks > self.source_count:
            raise ValueError("more sources without named sinks than sources")
        if any(count < 1 for count in self.findings_by_kind.values()):
            raise ValueError("a kind is listed only when it was found")
        if sum(self.findings_by_kind.values()) != self.finding_count:
            raise ValueError("finding_count must equal the sum of findings_by_kind")
        return self


class PackageSummary(StrictAuditModel):
    """Stored findings counted by package and by sink kind.

    ``kinds`` gives the columns in display order. Every column total equals the sum of
    that kind over the rows.
    """

    kinds: list[KindTotal] = Field(default_factory=list)
    packages: list[PackageRow] = Field(default_factory=list)

    @model_validator(mode="after")
    def _totals_agree(self) -> PackageSummary:
        kinds = [total.kind for total in self.kinds]
        if len(set(kinds)) != len(kinds):
            raise ValueError("a kind is listed twice")
        names = [row.package for row in self.packages]
        if len(set(names)) != len(names):
            raise ValueError("a package is listed twice")
        found = {kind for row in self.packages for kind in row.findings_by_kind}
        if found != set(kinds):
            raise ValueError("kinds must be exactly the kinds the packages hold")
        for total in self.kinds:
            counted = sum(row.findings_by_kind.get(total.kind, 0) for row in self.packages)
            if counted != total.finding_count:
                raise ValueError(f"total for {total.kind.value} does not match its rows")
        return self

    @property
    def source_count(self) -> int:
        """Sources counted over every package."""
        return sum(row.source_count for row in self.packages)

    @property
    def finding_count(self) -> int:
        """Findings counted over every package."""
        return sum(row.finding_count for row in self.packages)

    @property
    def sources_without_named_sinks(self) -> int:
        """Sources with no finding, counted over every package."""
        return sum(row.sources_without_named_sinks for row in self.packages)
