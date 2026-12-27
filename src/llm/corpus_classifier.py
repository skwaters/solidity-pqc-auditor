"""Classify the stored corpus findings in full mode and store the result.

The stored findings index is built by the scanner alone and is reproducible. What a
model says about a finding is not, so it is kept in a file of its own:

    website/data/classified_findings.json

Each stored classification names its finding by id and carries a SHA-256 of the source
text the finding quotes. A classification whose finding has gone, or whose quoted text
has changed, is out of date. ``--prune`` removes those without a new run.

Print the estimate (no call is made):

    python -m llm.corpus_classifier

Run it for real. A live run is metered, so it needs both switches and stops at a budget:

    PQC_LIVE_LLM_CLASSIFY=1 python -m llm.corpus_classifier --live --budget-usd 2.00

A model's migration difficulty is kept only where the scanner settles none. Where the
scanner's signer answer settles it, the stored value is the scanner's, with its reason.
After a change to the scanner, apply what it settles now (no call is made):

    python -m llm.corpus_classifier --settle

The guidance a classification call writes is replaced by a step of its own, which is
told the scanner's answer (``llm.guidance``). ``llm.stored_guidance`` runs that step
over this file, and records which model wrote each text and from which prompt.

Only repository-relative paths and public source text are sent to the model.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from pathlib import Path

from pydantic import Field, ValidationError, field_validator, model_validator

from corpus.index import FindingsIndex, load_findings_index, stable_finding_id
from corpus.manifest import CorpusError, load_corpus_manifest, resolve_entry_path
from llm.classifier import (
    ClassificationError,
    Completion,
    LLMCompletionClient,
    ModelRouterConfig,
    OpenAICompatibleClient,
    SinkMatch,
    describe_classification_task,
    load_router_config_from_env,
    map_matched_pattern_to_primitive,
    select_model,
)
from llm.context_tools import ALLOWED_TOOLS, ContextToolError, execute_context_tool
from llm.full_classifier import classify_sink_for_full_mode
from llm.investigation import DEFAULT_MAX_STEPS
from llm.metered import (
    DEFAULT_BUDGET_USD,
    MAX_BUDGET_USD,
    PRICES,
    BudgetExceededError,
    CompletionTransport,
    MeteredClient,
    ModelPrice,
    ModelUsage,
    validate_budget,
)
from llm.tool_classifier import DEFAULT_TOOL_CALL_LIMIT
from pipeline.discovery import discover_solidity_files
from scanner.citation_guardrails import CitationGuardrailError, load_source_text
from scanner.sink_scanner import scan_solidity_file
from schemas.audit_schema import (
    MAX_SIGNER_NOTE_CHARS,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    StrictAuditModel,
    UsageCategory,
    settled_difficulty,
    settled_reason,
    settled_reasons,
    signer_fields,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "corpus" / "tracked_manifest.json"
DEFAULT_INDEX = ROOT / "website" / "data" / "findings_index.json"
DEFAULT_OUTPUT = ROOT / "website" / "data" / "classified_findings.json"
LIVE_FLAG = "PQC_LIVE_LLM_CLASSIFY"

MAX_TEXT_CHARS = 1_500
MAX_FINDING_ID_CHARS = 600
MAX_MODEL_NAME_CHARS = 100
MAX_REASON_CHARS = 200
# What a check found false in a reason: a short sentence with the names it found.
MAX_REFUSAL_CHARS = 400
MAX_GUIDANCE_NOTES = 12

# The estimate counts 3 characters to a token and 300 output tokens to a call.
ESTIMATE_CHARS_PER_TOKEN = 3
ESTIMATE_OUTPUT_TOKENS = 300
# The lines of a full-mode prompt that are not the instructions, the path or the source.
ESTIMATE_PROMPT_FRAME_CHARS = 260
ESTIMATE_SYSTEM_TOKENS = 20
# Full mode allows 3 citation attempts, each of up to 3 tool requests, 3 schema
# attempts and one more call, and then an investigation of up to 4 steps.
CITATION_ATTEMPTS = 3
SCHEMA_ATTEMPTS = 3
CEILING_CALLS_PER_FINDING = (
    CITATION_ATTEMPTS * (DEFAULT_TOOL_CALL_LIMIT + SCHEMA_ATTEMPTS + 1) + DEFAULT_MAX_STEPS
)

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_MODEL_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")
_NOTE_ID_PATTERN = re.compile(r"note-[a-z0-9]+(-[a-z0-9]+)*")
_KEY_LIKE = re.compile(r"\b(sk|key|pk)-[A-Za-z0-9_*.-]+")
_COST_TOLERANCE = 1e-6


class CorpusClassificationError(Exception):
    """Raised when the stored findings cannot be classified or stored as asked."""


class LocalPathError(CorpusClassificationError):
    """Raised before a prompt that names a path on this machine is sent."""


def context_digest(context_window: str) -> str:
    """Return the SHA-256 of the source text a finding quotes."""
    return hashlib.sha256(context_window.encode("utf-8")).hexdigest()


def is_plain_text(text: str) -> bool:
    """Return whether text is one line with no control or invisible format characters."""
    if text != text.strip() or "  " in text:
        return False
    return all(
        character == " " or not unicodedata.category(character).startswith(("C", "Z"))
        for character in text
    )


def clean_model_text(text: str) -> str:
    """Return model text as one plain line.

    Control characters and invisible format characters, which include the marks that
    reverse the direction of displayed text, are removed. Runs of white space become
    one space.
    """
    spaced = "".join(
        " " if character.isspace() or unicodedata.category(character).startswith("Z") else character
        for character in text
    )
    visible = "".join(
        character for character in spaced if not unicodedata.category(character).startswith("C")
    )
    return " ".join(visible.split())


class DifficultySource(StrEnum):
    """Who decided a stored finding's migration difficulty.

    * ``SCANNER``: the scanner settles it, by its signer answer or, where no signer is
      checked, by the kind of line (``settled_difficulty`` in ``schemas.audit_schema``).
      No model's answer takes part.
    * ``MODEL``: the scanner settles nothing for this finding, and the model named in
      ``model`` gave the difficulty.
    """

    SCANNER = "SCANNER"
    MODEL = "MODEL"


class StoredClassification(StrictAuditModel):
    """What a model said about one stored finding, and who decided its difficulty.

    ``model`` gave the usage and the rationale. Where the guidance step has run,
    ``guidance_model`` wrote ``migration_guidance`` from the prompt with the digest
    ``guidance_prompt_sha256``, which showed it the notes in ``guidance_note_ids``. The
    three are given together. With none of them, the guidance is what the classification
    call wrote.

    ``rationale`` is always what ``model`` said. Where a check found a false statement
    in it, ``rationale_refused`` says what the check found and ``scanner_note`` holds
    the scanner's own note on the line, which the site shows in its place
    (``llm.stored_reasons``). The two are given together, or neither is given.
    """

    finding_id: str = Field(..., min_length=1, max_length=MAX_FINDING_ID_CHARS)
    context_sha256: str
    usage_category: UsageCategory
    migration_difficulty: MigrationDifficulty
    difficulty_by: DifficultySource
    difficulty_reason: str = Field(default="", max_length=MAX_TEXT_CHARS)
    rationale: str = Field(default="", max_length=MAX_TEXT_CHARS)
    migration_guidance: str = Field(default="", max_length=MAX_TEXT_CHARS)
    model: str = Field(..., min_length=1, max_length=MAX_MODEL_NAME_CHARS)
    guidance_model: str = Field(default="", max_length=MAX_MODEL_NAME_CHARS)
    guidance_prompt_sha256: str = ""
    guidance_note_ids: list[str] = Field(default_factory=list, max_length=MAX_GUIDANCE_NOTES)
    rationale_refused: str = Field(default="", max_length=MAX_REFUSAL_CHARS)
    scanner_note: str = Field(default="", max_length=MAX_SIGNER_NOTE_CHARS)

    @field_validator("context_sha256")
    @classmethod
    def _digest_is_sha256(cls, value: str) -> str:
        if _SHA256_PATTERN.fullmatch(value) is None:
            raise ValueError("context_sha256 must be 64 lowercase hexadecimal characters")
        return value

    @field_validator("guidance_note_ids")
    @classmethod
    def _note_ids_are_distinct_ids(cls, value: list[str]) -> list[str]:
        if any(_NOTE_ID_PATTERN.fullmatch(note_id) is None for note_id in value):
            raise ValueError("guidance_note_ids must hold reference note ids")
        if len(set(value)) != len(value):
            raise ValueError("guidance_note_ids names a note twice")
        return value

    @model_validator(mode="after")
    def _guidance_fields_go_together(self) -> StoredClassification:
        if not self.guidance_model:
            if self.guidance_prompt_sha256 or self.guidance_note_ids:
                raise ValueError("the guidance fields are given together, or none is given")
            return self
        if _MODEL_NAME_PATTERN.fullmatch(self.guidance_model) is None:
            raise ValueError("guidance_model must be a plain model name")
        if _SHA256_PATTERN.fullmatch(self.guidance_prompt_sha256) is None:
            raise ValueError("guidance_prompt_sha256 must be 64 lowercase hexadecimal characters")
        if not self.migration_guidance:
            raise ValueError("guidance a model wrote must not be empty")
        return self

    @field_validator("rationale", "migration_guidance")
    @classmethod
    def _text_is_plain(cls, value: str) -> str:
        if not is_plain_text(value):
            raise ValueError("model text must be one plain line")
        return value

    @field_validator("rationale_refused", "scanner_note")
    @classmethod
    def _shown_text_is_plain(cls, value: str) -> str:
        if not is_plain_text(value):
            raise ValueError("text shown in place of a reason must be one plain line")
        return value

    @model_validator(mode="after")
    def _a_refused_reason_has_a_note_to_show(self) -> StoredClassification:
        if bool(self.rationale_refused) != bool(self.scanner_note):
            raise ValueError(
                "rationale_refused and scanner_note are given together, or neither is given"
            )
        if self.rationale_refused and not self.rationale:
            raise ValueError("there is no rationale to refuse")
        return self

    @field_validator("model")
    @classmethod
    def _model_is_a_plain_name(cls, value: str) -> str:
        if _MODEL_NAME_PATTERN.fullmatch(value) is None:
            raise ValueError("model must be a plain model name")
        return value

    @model_validator(mode="after")
    def _reason_fits_who_decided(self) -> StoredClassification:
        if self.difficulty_by is DifficultySource.MODEL:
            if self.difficulty_reason:
                raise ValueError("a model's difficulty carries no scanner reason")
            return self
        if settled_reasons().get(self.difficulty_reason) is not self.migration_difficulty:
            raise ValueError(
                "a difficulty settled by the scanner carries the scanner's reason for that value"
            )
        return self


def scanner_difficulty(
    support: SignerSupport, primitive: PrimitiveType | None = None
) -> tuple[MigrationDifficulty, str] | None:
    """Return the difficulty the scanner settles for a line, with its reason.

    The signer answer settles it where it can. Where it is ``NOT_APPLICABLE`` and
    ``primitive`` is given, the kind of line does (``schemas.audit_schema``).
    """
    settled = settled_difficulty(support, primitive)
    if settled is None:
        return None
    return settled, settled_reason(support, primitive)


def sink_difficulty(sink: SinkMatch) -> tuple[MigrationDifficulty, str] | None:
    """Return the difficulty the scanner settles for a scanner finding, with its reason."""
    return scanner_difficulty(
        signer_fields(sink)["signer_support"],
        map_matched_pattern_to_primitive(str(sink["matched_pattern"])),
    )


class StoredModelUsage(StrictAuditModel):
    """Calls made to one model over every run that wrote the file."""

    model: str = Field(..., min_length=1, max_length=MAX_MODEL_NAME_CHARS)
    calls: int = Field(..., ge=0)
    prompt_tokens: int = Field(..., ge=0)
    completion_tokens: int = Field(..., ge=0)
    cost_usd: float = Field(..., ge=0)

    @field_validator("model")
    @classmethod
    def _model_is_a_plain_name(cls, value: str) -> str:
        if _MODEL_NAME_PATTERN.fullmatch(value) is None:
            raise ValueError("model must be a plain model name")
        return value


class ClassifiedFindings(StrictAuditModel):
    """Stored full-mode classifications, with what producing them cost."""

    generated_on: str
    # The day the guidance step last wrote guidance into this file, or "" when it has not.
    guidance_written_on: str = ""
    usage: list[StoredModelUsage] = Field(default_factory=list)
    cost_usd: float = Field(default=0.0, ge=0, le=MAX_BUDGET_USD)
    classifications: list[StoredClassification] = Field(default_factory=list)

    @field_validator("generated_on")
    @classmethod
    def _date_is_iso(cls, value: str) -> str:
        if date.fromisoformat(value).isoformat() != value:
            raise ValueError("generated_on must be a date written YYYY-MM-DD")
        return value

    @field_validator("guidance_written_on")
    @classmethod
    def _guidance_date_is_iso_or_empty(cls, value: str) -> str:
        if value and date.fromisoformat(value).isoformat() != value:
            raise ValueError("guidance_written_on must be a date written YYYY-MM-DD, or empty")
        return value

    @model_validator(mode="after")
    def _entries_are_distinct_and_costs_agree(self) -> ClassifiedFindings:
        ids = [entry.finding_id for entry in self.classifications]
        if len(set(ids)) != len(ids):
            raise ValueError("a finding is classified twice")
        models = [record.model for record in self.usage]
        if len(set(models)) != len(models):
            raise ValueError("a model is listed twice")
        if abs(sum(record.cost_usd for record in self.usage) - self.cost_usd) > _COST_TOLERANCE:
            raise ValueError("cost_usd must equal the sum of the cost of each model")
        return self


# --- What to classify --------------------------------------------------------------------


@dataclass(frozen=True)
class PlannedSink:
    """One stored finding as full mode will be asked about it."""

    finding_id: str
    sink: SinkMatch
    model: str


def repository_path(path: Path, root: Path) -> str:
    """Return ``path`` relative to ``root``, with forward slashes.

    Raises:
        LocalPathError: The path is not inside ``root``.
    """
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise LocalPathError(f"{path.name} is outside the repository") from exc


def _stable_name(file_path: Path, target: Path) -> str:
    base = target if target.is_dir() else target.parent
    return file_path.resolve().relative_to(base.resolve()).as_posix()


def plan_sinks(
    manifest_path: Path,
    index: FindingsIndex,
    *,
    root: Path = ROOT,
    router: ModelRouterConfig | None = None,
) -> list[PlannedSink]:
    """Scan the tracked corpus again and pair each sink with its stored finding.

    A sink's ``file_path`` is made relative to ``root``, so no path of this machine is
    in a prompt.

    Raises:
        CorpusClassificationError: The scan does not give the findings the index holds.
        LocalPathError: A tracked file is outside ``root``.
        CorpusError: The manifest is invalid.
    """
    routing = router or ModelRouterConfig()
    manifest = load_corpus_manifest(manifest_path)
    planned: list[PlannedSink] = []
    for entry in manifest.entries:
        target = resolve_entry_path(entry, manifest_dir=manifest_path.parent)
        if not target.exists():
            raise CorpusClassificationError(f"tracked source is missing: {entry.corpus_id}")
        for file_path in discover_solidity_files(target):
            relative = repository_path(file_path, root)
            for found in scan_solidity_file(str(file_path)):
                sink: SinkMatch = {**found, "file_path": relative}
                pattern = str(sink["matched_pattern"])
                planned.append(
                    PlannedSink(
                        finding_id=stable_finding_id(
                            corpus_id=entry.corpus_id,
                            revision=entry.revision,
                            file_path=_stable_name(file_path, target),
                            line_number=int(sink["line_number"]),
                            matched_pattern=pattern,
                        ),
                        sink=sink,
                        model=select_model(pattern, str(sink["context_window"]), routing),
                    )
                )
    stored = {
        finding.finding_id: finding.context_window
        for entry in index.entries
        for finding in entry.findings
    }
    scanned = {item.finding_id: str(item.sink["context_window"]) for item in planned}
    if scanned != stored or len(planned) != len(scanned):
        raise CorpusClassificationError(
            "the stored index does not match a fresh scan; run: python -m corpus.publish"
        )
    return planned


def check_sink_paths(planned: Sequence[PlannedSink]) -> None:
    """Refuse a sink whose path is absolute or climbs out of the repository.

    Raises:
        LocalPathError: A path is not a plain repository-relative path.
    """
    for item in planned:
        path = Path(str(item.sink["file_path"]))
        if path.is_absolute() or ".." in path.parts or "\\" in str(item.sink["file_path"]):
            raise LocalPathError(f"{item.finding_id} does not have a repository-relative path")


@dataclass
class PathGuardTransport:
    """Refuse to send a prompt that names a directory of this machine."""

    transport: CompletionTransport
    forbidden: tuple[str, ...] = field(default_factory=lambda: local_directories())

    def complete_with_usage(
        self, prompt: str, *, model: str, max_output_tokens: int | None = None
    ) -> Completion:
        """Send the prompt on, unless it holds a forbidden directory."""
        for directory in self.forbidden:
            if directory and directory in prompt:
                raise LocalPathError("a prompt names a directory of this machine")
        return self.transport.complete_with_usage(
            prompt, model=model, max_output_tokens=max_output_tokens
        )


def local_directories(root: Path = ROOT) -> tuple[str, ...]:
    """Return the directories whose names must not be in a prompt."""
    return tuple(sorted({str(root), str(root.resolve()), str(Path.home())}))


# --- Estimate ----------------------------------------------------------------------------


@dataclass(frozen=True)
class RunEstimate:
    """What classifying a set of findings may cost, before any call."""

    finding_count: int
    findings_by_model: dict[str, int]
    one_call_usd: float
    ceiling_calls: int
    ceiling_usd: float


def _longest_tool_result(sink: SinkMatch, root: Path) -> int:
    """The length of the longest result a context tool can return for a sink."""
    return max(
        len(
            execute_context_tool(
                tool,
                file_path=root / str(sink["file_path"]),
                line_number=int(sink["line_number"]),
            )
        )
        for tool in sorted(ALLOWED_TOOLS)
    )


def estimate_run(
    planned: Sequence[PlannedSink],
    *,
    prices: Mapping[str, ModelPrice] = PRICES,
    root: Path = ROOT,
) -> RunEstimate:
    """Estimate one call per finding, and the ceiling with every retry used.

    The ceiling counts every retry, with the longest tool result for the sink attached
    three times to every call.

    Raises:
        CorpusClassificationError: A finding is routed to a model with no recorded price.
    """
    by_model: dict[str, int] = {}
    one_call = 0.0
    ceiling = 0.0
    for item in planned:
        price = prices.get(item.model)
        if price is None:
            raise CorpusClassificationError(f"no price is recorded for model {item.model!r}")
        by_model[item.model] = by_model.get(item.model, 0) + 1
        prompt_chars = (
            len(describe_classification_task())
            + ESTIMATE_PROMPT_FRAME_CHARS
            + len(str(item.sink["file_path"]))
            + len(str(item.sink["context_window"]))
        )
        full_chars = prompt_chars + DEFAULT_TOOL_CALL_LIMIT * _longest_tool_result(item.sink, root)
        one_call += price.cost(
            prompt_chars // ESTIMATE_CHARS_PER_TOKEN + ESTIMATE_SYSTEM_TOKENS,
            ESTIMATE_OUTPUT_TOKENS,
        )
        ceiling += CEILING_CALLS_PER_FINDING * price.cost(
            full_chars // ESTIMATE_CHARS_PER_TOKEN + ESTIMATE_SYSTEM_TOKENS,
            ESTIMATE_OUTPUT_TOKENS,
        )
    return RunEstimate(
        finding_count=len(planned),
        findings_by_model=by_model,
        one_call_usd=one_call,
        ceiling_calls=CEILING_CALLS_PER_FINDING * len(planned),
        ceiling_usd=ceiling,
    )


# --- Run ---------------------------------------------------------------------------------


@dataclass
class RunOutcome:
    """What one run produced."""

    classified: list[StoredClassification] = field(default_factory=list)
    failures: list[tuple[str, str]] = field(default_factory=list)
    not_attempted: list[str] = field(default_factory=list)
    stopped_for_budget: bool = False


def short_reason(error: BaseException) -> str:
    """Return a one-line reason that is safe to print: short, with key-like text masked.

    A text cut at the limit can end in a space, which a stored record refuses as not one
    plain line, so the space is cut too.
    """
    text = _KEY_LIKE.sub(r"\1-***", clean_model_text(str(error)))
    name = type(error).__name__
    return f"{name}: {text}"[:MAX_REASON_CHARS].rstrip()


def to_stored(item: PlannedSink, finding: CryptographicFinding) -> StoredClassification:
    """Return the stored form of a full-mode finding.

    Raises:
        ValidationError: The model's text is too long to store.
    """
    settled = scanner_difficulty(finding.signer_support, finding.primitive_type)
    return StoredClassification(
        finding_id=item.finding_id,
        context_sha256=context_digest(str(item.sink["context_window"])),
        usage_category=finding.usage_category,
        migration_difficulty=finding.migration_difficulty if settled is None else settled[0],
        difficulty_by=DifficultySource.MODEL if settled is None else DifficultySource.SCANNER,
        difficulty_reason="" if settled is None else settled[1],
        rationale=clean_model_text(finding.rationale),
        migration_guidance=clean_model_text(finding.migration_guidance),
        model=item.model,
    )


def classify_planned(
    planned: Sequence[PlannedSink],
    client: LLMCompletionClient,
    *,
    router: ModelRouterConfig | None = None,
    checkpoint: Callable[[RunOutcome], object] | None = None,
) -> RunOutcome:
    """Classify each planned sink in full mode, stopping when the budget is reached.

    The working directory must be the repository root, because full mode reads each
    sink's file by its relative path. A finding the model cannot classify is recorded
    as a failure and the run goes on. ``checkpoint`` is called after every finding, so
    answers that were paid for can be stored before the run ends.

    Raises:
        LocalPathError: A sink does not have a repository-relative path.
        CorpusClassificationError: A sink's file cannot be read from the working directory.
    """
    check_sink_paths(planned)
    outcome = RunOutcome()
    for position, item in enumerate(planned):
        path = Path(str(item.sink["file_path"]))
        if not path.is_file():
            raise CorpusClassificationError(
                f"{path.as_posix()} is not readable here; run from the repository root"
            )
        try:
            finding = classify_sink_for_full_mode(
                item.sink,
                client,
                source_text=load_source_text(str(path)),
                router=router,
            )
            outcome.classified.append(to_stored(item, finding))
        except BudgetExceededError:
            outcome.stopped_for_budget = True
            outcome.not_attempted = [later.finding_id for later in planned[position:]]
            break
        except (
            ClassificationError,
            CitationGuardrailError,
            ContextToolError,
            ValidationError,
        ) as exc:
            outcome.failures.append((item.finding_id, short_reason(exc)))
        if checkpoint is not None:
            checkpoint(outcome)
    return outcome


# --- Stored file -------------------------------------------------------------------------


def current_digests(index: FindingsIndex) -> dict[str, str]:
    """Return the digest of the quoted source for every finding in the index."""
    return {
        finding.finding_id: context_digest(finding.context_window)
        for entry in index.entries
        for finding in entry.findings
    }


def stale_ids(stored: ClassifiedFindings, index: FindingsIndex) -> list[str]:
    """Return the classifications whose finding is gone or quotes other text now."""
    digests = current_digests(index)
    return [
        entry.finding_id
        for entry in stored.classifications
        if digests.get(entry.finding_id) != entry.context_sha256
    ]


def prune(stored: ClassifiedFindings, index: FindingsIndex) -> ClassifiedFindings:
    """Return the stored file without its out-of-date classifications."""
    stale = set(stale_ids(stored, index))
    kept = [entry for entry in stored.classifications if entry.finding_id not in stale]
    return ClassifiedFindings(
        generated_on=stored.generated_on,
        guidance_written_on=stored.guidance_written_on,
        usage=stored.usage,
        cost_usd=stored.cost_usd,
        classifications=kept,
    )


def settle(stored: ClassifiedFindings, planned: Sequence[PlannedSink]) -> ClassifiedFindings:
    """Return the stored file with each difficulty as the scanner settles it now.

    A classification whose finding the scanner settles carries the settled value and its
    reason. One the scanner used to settle and no longer does has lost the model's own
    value, so it is dropped, and the next run classifies it again. Everything else is
    kept as it is. No call is made.
    """
    sinks = {item.finding_id: item.sink for item in planned}
    kept: list[StoredClassification] = []
    for entry in stored.classifications:
        sink = sinks.get(entry.finding_id)
        settled = None if sink is None else sink_difficulty(sink)
        if sink is None:
            kept.append(entry)
        elif settled is not None:
            kept.append(
                StoredClassification.model_validate(
                    {
                        **entry.model_dump(),
                        "migration_difficulty": settled[0],
                        "difficulty_by": DifficultySource.SCANNER,
                        "difficulty_reason": settled[1],
                    }
                )
            )
        elif entry.difficulty_by is DifficultySource.MODEL:
            kept.append(entry)
    return ClassifiedFindings(
        generated_on=stored.generated_on,
        guidance_written_on=stored.guidance_written_on,
        usage=stored.usage,
        cost_usd=stored.cost_usd,
        classifications=kept,
    )


def add_usage(
    stored: Sequence[StoredModelUsage], spent: Mapping[str, ModelUsage]
) -> list[StoredModelUsage]:
    """Return the stored usage records with what a run spent added, in order of model."""
    totals = {
        record.model: ModelUsage(
            calls=record.calls,
            prompt_tokens=record.prompt_tokens,
            completion_tokens=record.completion_tokens,
            cost_usd=record.cost_usd,
        )
        for record in stored
    }
    for model, used in spent.items():
        total = totals.setdefault(model, ModelUsage())
        total.calls += used.calls
        total.prompt_tokens += used.prompt_tokens
        total.completion_tokens += used.completion_tokens
        total.cost_usd += used.cost_usd
    return [
        StoredModelUsage(
            model=model,
            calls=total.calls,
            prompt_tokens=total.prompt_tokens,
            completion_tokens=total.completion_tokens,
            cost_usd=round(total.cost_usd, 6),
        )
        for model, total in sorted(totals.items())
    ]


def merge_run(
    previous: ClassifiedFindings | None,
    outcome: RunOutcome,
    usage: Mapping[str, ModelUsage],
    *,
    index: FindingsIndex,
    today: str,
) -> ClassifiedFindings:
    """Return the stored file after a run: new answers replace old, usage is added up.

    Classifications are kept in the order of the index. Out-of-date ones are dropped.
    """
    answers: dict[str, StoredClassification] = {}
    if previous is not None:
        answers.update(
            {entry.finding_id: entry for entry in prune(previous, index).classifications}
        )
    answers.update({entry.finding_id: entry for entry in outcome.classified})
    records = add_usage([] if previous is None else previous.usage, usage)
    return ClassifiedFindings(
        generated_on=today,
        guidance_written_on="" if previous is None else previous.guidance_written_on,
        usage=records,
        cost_usd=round(sum(record.cost_usd for record in records), 6),
        classifications=[answers[key] for key in current_digests(index) if key in answers],
    )


def render_classified(stored: ClassifiedFindings) -> str:
    """Return the stored file's text."""
    return stored.model_dump_json(indent=2) + "\n"


def write_classified(stored: ClassifiedFindings, path: Path = DEFAULT_OUTPUT) -> None:
    """Write the stored file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_classified(stored), encoding="utf-8")


def load_classified(path: Path = DEFAULT_OUTPUT) -> ClassifiedFindings:
    """Load the stored file.

    Raises:
        CorpusClassificationError: The file is missing or not valid.
    """
    if not path.is_file():
        raise CorpusClassificationError(f"stored classifications do not exist: {path.name}")
    try:
        return ClassifiedFindings.model_validate_json(path.read_text(encoding="utf-8"))
    except (ValidationError, OSError, ValueError) as exc:
        raise CorpusClassificationError(f"invalid stored classifications: {exc}") from exc


# --- Command -----------------------------------------------------------------------------


def live_run_allowed(live: bool, env: Mapping[str, str]) -> bool:
    """Return whether both switches for a metered run are on."""
    return live and env.get(LIVE_FLAG, "") == "1"


def pending_sinks(
    planned: Sequence[PlannedSink], previous: ClassifiedFindings | None, index: FindingsIndex
) -> list[PlannedSink]:
    """Return the planned sinks that have no up-to-date stored classification."""
    if previous is None:
        return list(planned)
    done = {entry.finding_id for entry in prune(previous, index).classifications}
    return [item for item in planned if item.finding_id not in done]


def _print_estimate(estimate: RunEstimate, budget_usd: float) -> None:
    print("Full-mode classification budget")
    print(f"  findings to classify: {estimate.finding_count}")
    for model, count in sorted(estimate.findings_by_model.items()):
        print(f"  routed to {model}: {count}")
    print(f"  one call per finding: {estimate.finding_count} calls, ${estimate.one_call_usd:.4f}")
    print(
        f"  ceiling with every retry: {estimate.ceiling_calls} calls, ${estimate.ceiling_usd:.2f}"
    )
    print(f"  enforced budget: ${budget_usd:.2f}")


def _print_outcome(outcome: RunOutcome, client: MeteredClient) -> None:
    print(f"Classified {len(outcome.classified)} findings in {client.calls} calls")
    for model, spent in sorted(client.usage.items()):
        print(
            f"  {model}: {spent.calls} calls, {spent.prompt_tokens} input tokens, "
            f"{spent.completion_tokens} output tokens, ${spent.cost_usd:.4f}"
        )
    print(f"  total: ${client.spent_usd:.4f}")
    for finding_id, reason in outcome.failures:
        print(f"  failed: {finding_id}: {reason}")
    if outcome.stopped_for_budget:
        print(f"  stopped at the budget with {len(outcome.not_attempted)} findings not attempted")


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: CompletionTransport | None = None,
    today: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Classify the stored corpus findings in full mode and store the result."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Corpus manifest")
    parser.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="Stored findings index")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="File to write")
    parser.add_argument(
        "--live",
        action="store_true",
        help=f"Call a live model. Requires {LIVE_FLAG}=1 and LLM_API_KEY.",
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=DEFAULT_BUDGET_USD,
        help=f"Stop before this many US dollars are spent (at most {MAX_BUDGET_USD:.2f})",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Classify every finding again, not only the ones with no stored classification",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Remove out-of-date stored classifications and exit. No call is made.",
    )
    parser.add_argument(
        "--settle",
        action="store_true",
        help=(
            "Give each stored classification the difficulty the scanner settles for its "
            "finding, and exit. No call is made."
        ),
    )
    args = parser.parse_args(argv)
    environment = os.environ if env is None else env
    manifest_path: Path = args.manifest.resolve()
    output: Path = args.output.resolve()

    try:
        budget = validate_budget(args.budget_usd)
        index = load_findings_index(args.index.resolve())
        previous = load_classified(output) if output.is_file() else None
        if args.prune:
            if previous is None:
                print("There are no stored classifications to prune.")
                return 0
            removed = stale_ids(previous, index)
            write_classified(prune(previous, index), output)
            print(f"Removed {len(removed)} out-of-date classifications from {output.name}")
            return 0

        router = load_router_config_from_env()
        planned = plan_sinks(manifest_path, index, router=router)
        if args.settle:
            if previous is None:
                print("There are no stored classifications to settle.")
                return 0
            settled = settle(previous, planned)
            write_classified(settled, output)
            by_scanner = sum(
                entry.difficulty_by is DifficultySource.SCANNER for entry in settled.classifications
            )
            dropped = len(previous.classifications) - len(settled.classifications)
            print(
                f"{by_scanner} of {len(settled.classifications)} difficulties are settled by "
                f"the scanner in {output.name}; {dropped} classifications were dropped"
            )
            return 0
        pending = planned if args.all else pending_sinks(planned, previous, index)
        _print_estimate(estimate_run(pending), budget)
        if not args.live:
            print(f"No call was made. Pass --live with {LIVE_FLAG}=1 to run it.")
            return 0
        if not live_run_allowed(args.live, environment):
            print(f"A live run requires {LIVE_FLAG}=1.", file=sys.stderr)
            return 2
        if not pending:
            print("Every stored finding already has a classification.")
            return 0

        sender = transport if transport is not None else OpenAICompatibleClient.from_env()
        client = MeteredClient(PathGuardTransport(sender), budget_usd=budget)
        os.chdir(ROOT)
        earlier = None if args.all else previous
        run_date = today or date.today().isoformat()

        def store(so_far: RunOutcome) -> ClassifiedFindings:
            stored = merge_run(earlier, so_far, client.usage, index=index, today=run_date)
            write_classified(stored, output)
            return stored

        # The file is written after every finding, so a run that is cut short keeps
        # the answers it has paid for.
        outcome = classify_planned(pending, client, router=router, checkpoint=store)
        stored = store(outcome)
        _print_outcome(outcome, client)
        print(f"Wrote {output.name}: {len(stored.classifications)} classifications")
        return 0 if not outcome.failures and not outcome.stopped_for_budget else 1
    except (
        CorpusClassificationError,
        CorpusError,
        ClassificationError,
        ValueError,
    ) as exc:
        print(short_reason(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
