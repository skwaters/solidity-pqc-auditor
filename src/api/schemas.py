"""HTTP request contracts for the audit API."""

from __future__ import annotations

from pydantic import Field, model_validator

from pipeline.audit import AuditMode
from scanner.limits import MAX_FILE_NAME_CHARS, MAX_SOURCE_CHARS, MAX_WINDOW_SIZE
from schemas.audit_schema import StrictAuditModel


class AuditRequest(StrictAuditModel):
    """Body for ``POST /audit``. Provide exactly one of ``path`` or ``source``.

    ``source`` is text from a caller that is not trusted, so it, ``file_name`` and
    ``window_size`` are limited in size.
    """

    mode: AuditMode = AuditMode.SCAN_ONLY
    path: str | None = Field(
        default=None,
        description="Local filesystem path to a .sol file or directory",
    )
    source: str | None = Field(
        default=None,
        max_length=MAX_SOURCE_CHARS,
        description="Inline Solidity source text to audit",
    )
    file_name: str = Field(
        default="uploaded.sol",
        min_length=1,
        max_length=MAX_FILE_NAME_CHARS,
        description="Display/temp filename used when ``source`` is provided",
    )
    window_size: int = Field(
        default=15,
        ge=0,
        le=MAX_WINDOW_SIZE,
        description="Scanner context window radius",
    )

    @model_validator(mode="after")
    def require_exactly_one_input(self) -> AuditRequest:
        """Reject empty bodies and path+source combinations."""
        has_path = self.path is not None and self.path.strip() != ""
        has_source = self.source is not None
        if has_path and has_source:
            raise ValueError("provide exactly one of path or source, not both")
        if not has_path and not has_source:
            raise ValueError("provide exactly one of path or source")
        if has_source and self.source is not None and self.source.strip() == "":
            raise ValueError("source is empty")
        return self
