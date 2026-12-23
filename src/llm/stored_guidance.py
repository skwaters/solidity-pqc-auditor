"""Write the reason and the guidance of the stored classifications with the guidance step.

Two files hold what a model said about fixed findings:

    website/data/classified_findings.json       the tracked corpus (the Findings page)
    website/data/sample_classifications.json    the Auditor page's samples

This command leaves their usage labels and difficulties alone. For each stored
classification it asks the guidance step (``llm.guidance``) for a reason and guidance
written from the scanner's answer and the reference notes, and stores both texts with
the model that wrote them, the digest of the prompt and the ids of the notes shown. The
reason replaces the one the classification call gave.

Stored guidance is out of date when the prompt it was written from is not the prompt
that would be built today: the quoted source, the scanner's answer, the usage label, a
note or the wording of the prompt has changed. It is also out of date when its text or
its reason no longer passes the step's checks. Only out-of-date guidance is written.

A sample finding that is also a corpus finding takes the corpus answer, guidance
included, so the corpus file is done first and only the other sample findings are sent.

Print what is out of date and what writing it may cost (no call is made):

    python -m llm.stored_guidance

Write it. A live run is metered, so it needs both switches and stops at a budget:

    PQC_LIVE_LLM_GUIDANCE=1 python -m llm.stored_guidance --live --budget-usd 0.50

Only public source text, the scanner's answer and the notes are sent to the model.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from pydantic import ValidationError

from corpus.index import load_findings_index
from corpus.manifest import CorpusError
from llm.classifier import (
    ClassificationError,
    ClassificationPayload,
    LLMCompletionClient,
    ModelRouterConfig,
    OpenAICompatibleClient,
    load_router_config_from_env,
    merge_sink_with_classification,
)
from llm.corpus_classifier import (
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    ESTIMATE_CHARS_PER_TOKEN,
    ESTIMATE_OUTPUT_TOKENS,
    ESTIMATE_SYSTEM_TOKENS,
    ClassifiedFindings,
    CorpusClassificationError,
    PathGuardTransport,
    PlannedSink,
    StoredClassification,
    add_usage,
    check_sink_paths,
    clean_model_text,
    load_classified,
    plan_sinks,
    short_reason,
    write_classified,
)
from llm.corpus_classifier import DEFAULT_OUTPUT as CORPUS_ANSWERS
from llm.guidance import (
    DEFAULT_GUIDANCE_ATTEMPTS,
    build_guidance_prompt,
    check_guidance,
    check_reason,
    guidance_model,
    guidance_prompt_digest,
    write_guidance,
)
from llm.metered import (
    PRICES,
    BudgetExceededError,
    CompletionTransport,
    MeteredClient,
    ModelPrice,
    ModelUsage,
    UnpricedModelError,
    validate_budget,
)
from llm.reference_notes import ReferenceNote, notes_for_finding
from llm.sample_classifier import DEFAULT_OUTPUT as SAMPLE_ANSWERS
from llm.sample_classifier import corpus_answers, plan_sample_sinks, refresh
from pipeline.sample_scans import SAMPLES_DIR, SampleScansError
from schemas.audit_schema import CryptographicFinding

LIVE_FLAG = "PQC_LIVE_LLM_GUIDANCE"
# About 50 findings at a third of a cent each, with room for retries.
DEFAULT_GUIDANCE_BUDGET_USD = 0.50
# The longest feedback a retry adds to its prompt, in characters.
ESTIMATE_FEEDBACK_CHARS = 600


def stored_finding(item: PlannedSink, entry: StoredClassification) -> CryptographicFinding:
    """Return the finding full mode made: the scanner's sink with the stored labels."""
    payload = ClassificationPayload(
        usage_category=entry.usage_category,
        migration_difficulty=entry.migration_difficulty,
        rationale=entry.rationale,
        migration_guidance=entry.migration_guidance,
    )
    return merge_sink_with_classification(item.sink, payload)


def _notes(finding: CryptographicFinding) -> list[ReferenceNote]:
    return notes_for_finding(finding.primitive_type, finding.usage_category, finding.signer_support)


def current_digest(item: PlannedSink, entry: StoredClassification) -> str:
    """Return the digest of the prompt a stored classification's guidance is written from today."""
    finding = stored_finding(item, entry)
    return guidance_prompt_digest(finding, _notes(finding))


def is_current(item: PlannedSink, entry: StoredClassification) -> bool:
    """Return whether a stored answer was written from today's prompt and passes today's checks.

    Both of its texts are checked: the guidance, and the reason written with it.
    """
    finding = stored_finding(item, entry)
    notes = _notes(finding)
    return (
        entry.guidance_prompt_sha256 == guidance_prompt_digest(finding, notes)
        and not check_guidance(entry.migration_guidance, finding, notes)
        and not check_reason(entry.rationale, finding, notes)
    )


def out_of_date(stored: ClassifiedFindings, planned: Sequence[PlannedSink]) -> list[PlannedSink]:
    """Return the planned sinks whose stored guidance is not current.

    That is a stored classification the guidance step has not written for, one written
    from a prompt that has since changed, and one whose text the step's checks would
    refuse today. A sink with no stored classification has nothing to write guidance
    for, and is left out.
    """
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    return [
        item
        for item in planned
        if item.finding_id in by_id and not is_current(item, by_id[item.finding_id])
    ]


@dataclass(frozen=True)
class GuidanceEstimate:
    """What writing guidance for a set of findings may cost, before any call."""

    finding_count: int
    model: str
    one_call_usd: float
    ceiling_calls: int
    ceiling_usd: float


def estimate_guidance(
    pending: Sequence[PlannedSink],
    stored: ClassifiedFindings,
    *,
    model: str,
    prices: Mapping[str, ModelPrice] = PRICES,
    max_attempts: int = DEFAULT_GUIDANCE_ATTEMPTS,
) -> GuidanceEstimate:
    """Estimate one call per finding, and the ceiling with every attempt used.

    Raises:
        CorpusClassificationError: No price is recorded for ``model``.
    """
    price = prices.get(model)
    if price is None:
        raise CorpusClassificationError(f"no price is recorded for model {model!r}")
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    one_call = 0.0
    ceiling = 0.0
    for item in pending:
        finding = stored_finding(item, by_id[item.finding_id])
        chars = len(build_guidance_prompt(finding, _notes(finding)))
        one_call += price.cost(
            chars // ESTIMATE_CHARS_PER_TOKEN + ESTIMATE_SYSTEM_TOKENS, ESTIMATE_OUTPUT_TOKENS
        )
        ceiling += max_attempts * price.cost(
            (chars + ESTIMATE_FEEDBACK_CHARS) // ESTIMATE_CHARS_PER_TOKEN + ESTIMATE_SYSTEM_TOKENS,
            ESTIMATE_OUTPUT_TOKENS,
        )
    return GuidanceEstimate(
        finding_count=len(pending),
        model=model,
        one_call_usd=one_call,
        ceiling_calls=max_attempts * len(pending),
        ceiling_usd=ceiling,
    )


@dataclass
class GuidanceOutcome:
    """What one pass over a stored file produced."""

    written: list[StoredClassification] = field(default_factory=list)
    failures: list[tuple[str, str]] = field(default_factory=list)
    not_attempted: list[str] = field(default_factory=list)
    stopped_for_budget: bool = False


def write_stored_guidance(
    pending: Sequence[PlannedSink],
    stored: ClassifiedFindings,
    client: LLMCompletionClient,
    *,
    router: ModelRouterConfig | None = None,
    checkpoint: Callable[[GuidanceOutcome], object] | None = None,
) -> GuidanceOutcome:
    """Write guidance for each pending sink's stored classification.

    The reason written in the same call is stored with it, in place of the classification
    call's. A finding with no acceptable answer is recorded as a failure, keeps what it had,
    and the pass goes on. The pass stops when the budget is reached. ``checkpoint`` is
    called after every finding, so guidance that was paid for can be stored before the
    pass ends.

    Raises:
        LocalPathError: A sink does not have a repository-relative path.
        CorpusClassificationError: A pending sink has no stored classification.
    """
    check_sink_paths(pending)
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    missing = [item.finding_id for item in pending if item.finding_id not in by_id]
    if missing:
        raise CorpusClassificationError(f"no stored classification for {missing[0]}")
    outcome = GuidanceOutcome()
    for position, item in enumerate(pending):
        entry = by_id[item.finding_id]
        try:
            guidance = write_guidance(
                stored_finding(item, entry), client, model=guidance_model(router)
            )
            outcome.written.append(
                StoredClassification.model_validate(
                    {
                        **entry.model_dump(),
                        "rationale": clean_model_text(guidance.reason),
                        "migration_guidance": clean_model_text(guidance.text),
                        "guidance_model": guidance.model,
                        "guidance_prompt_sha256": guidance.prompt_sha256,
                        "guidance_note_ids": list(guidance.note_ids),
                    }
                )
            )
        except BudgetExceededError:
            outcome.stopped_for_budget = True
            outcome.not_attempted = [later.finding_id for later in pending[position:]]
            break
        except (ClassificationError, ValidationError) as exc:
            outcome.failures.append((item.finding_id, short_reason(exc)))
        if checkpoint is not None:
            checkpoint(outcome)
    return outcome


def apply_guidance(
    stored: ClassifiedFindings,
    outcome: GuidanceOutcome,
    usage: Mapping[str, ModelUsage],
    *,
    today: str,
) -> ClassifiedFindings:
    """Return the stored file with a pass's guidance in place and what it spent added.

    The day the classifications were made is kept. The guidance day changes only when
    the pass wrote something.
    """
    written = {entry.finding_id: entry for entry in outcome.written}
    records = add_usage(stored.usage, usage)
    return ClassifiedFindings(
        generated_on=stored.generated_on,
        guidance_written_on=today if written else stored.guidance_written_on,
        usage=records,
        cost_usd=round(sum(record.cost_usd for record in records), 6),
        classifications=[written.get(entry.finding_id, entry) for entry in stored.classifications],
    )


def usage_since(
    now: Mapping[str, ModelUsage], before: Mapping[str, ModelUsage]
) -> dict[str, ModelUsage]:
    """Return what was spent on each model between two readings of one client."""
    spent: dict[str, ModelUsage] = {}
    for model, total in now.items():
        earlier = before.get(model, ModelUsage())
        if total.calls > earlier.calls:
            spent[model] = ModelUsage(
                calls=total.calls - earlier.calls,
                prompt_tokens=total.prompt_tokens - earlier.prompt_tokens,
                completion_tokens=total.completion_tokens - earlier.completion_tokens,
                cost_usd=total.cost_usd - earlier.cost_usd,
            )
    return spent


def _snapshot(usage: Mapping[str, ModelUsage]) -> dict[str, ModelUsage]:
    return {
        model: ModelUsage(
            calls=spent.calls,
            prompt_tokens=spent.prompt_tokens,
            completion_tokens=spent.completion_tokens,
            cost_usd=spent.cost_usd,
        )
        for model, spent in usage.items()
    }


def _run_pass(
    name: str,
    pending: Sequence[PlannedSink],
    stored: ClassifiedFindings,
    client: MeteredClient,
    output: Path,
    *,
    router: ModelRouterConfig,
    today: str,
) -> tuple[ClassifiedFindings, GuidanceOutcome]:
    """Write guidance for one stored file, storing it after every finding."""
    before = _snapshot(client.usage)

    def store(so_far: GuidanceOutcome) -> ClassifiedFindings:
        updated = apply_guidance(stored, so_far, usage_since(client.usage, before), today=today)
        write_classified(updated, output)
        return updated

    outcome = write_stored_guidance(pending, stored, client, router=router, checkpoint=store)
    updated = store(outcome)
    spent = sum(used.cost_usd for used in usage_since(client.usage, before).values())
    calls = sum(used.calls for used in usage_since(client.usage, before).values())
    print(f"{name}: wrote guidance for {len(outcome.written)} findings in {calls} calls")
    print(f"  spent: ${spent:.4f}")
    for finding_id, reason in outcome.failures:
        print(f"  failed: {finding_id}: {reason}")
    if outcome.stopped_for_budget:
        print(f"  stopped at the budget with {len(outcome.not_attempted)} findings not attempted")
    return updated, outcome


def _print_estimate(name: str, estimate: GuidanceEstimate) -> None:
    print(f"{name}: {estimate.finding_count} findings have out-of-date guidance")
    print(
        f"  one call per finding to {estimate.model}: {estimate.finding_count} calls, "
        f"${estimate.one_call_usd:.4f}"
    )
    print(
        f"  ceiling with every retry: {estimate.ceiling_calls} calls, ${estimate.ceiling_usd:.2f}"
    )


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: CompletionTransport | None = None,
    today: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Write the guidance of the stored classifications with the guidance step."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Corpus manifest")
    parser.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="Stored findings index")
    parser.add_argument(
        "--corpus-answers",
        type=Path,
        default=CORPUS_ANSWERS,
        help="Stored classifications of the tracked corpus",
    )
    parser.add_argument("--samples", type=Path, default=SAMPLES_DIR, help="Folder of the samples")
    parser.add_argument(
        "--sample-answers",
        type=Path,
        default=SAMPLE_ANSWERS,
        help="Stored classifications of the samples",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help=f"Call a live model. Requires {LIVE_FLAG}=1 and LLM_API_KEY.",
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=DEFAULT_GUIDANCE_BUDGET_USD,
        help="Stop before this many US dollars are spent, over both files",
    )
    args = parser.parse_args(argv)
    environment = os.environ if env is None else env
    corpus_path: Path = args.corpus_answers.resolve()
    sample_path: Path = args.sample_answers.resolve()
    run_date = today or date.today().isoformat()

    try:
        budget = validate_budget(args.budget_usd)
        router = load_router_config_from_env()
        model = guidance_model(router)
        corpus = plan_sinks(
            args.manifest.resolve(), load_findings_index(args.index.resolve()), router=router
        )
        samples = plan_sample_sinks(args.samples.resolve(), router=router)
        corpus_stored = load_classified(corpus_path)
        sample_before = load_classified(sample_path)

        def sample_state(corpus_now: ClassifiedFindings) -> ClassifiedFindings:
            taken = corpus_answers(samples, corpus, corpus_now)
            return refresh(sample_before, samples, taken, today=run_date)

        corpus_pending = out_of_date(corpus_stored, corpus)
        # A sample finding that takes a corpus answer is counted with the corpus.
        taken_now = corpus_answers(samples, corpus, corpus_stored)
        sample_stored = sample_state(corpus_stored)
        sample_pending = [
            item for item in out_of_date(sample_stored, samples) if item.finding_id not in taken_now
        ]
        _print_estimate(
            corpus_path.name, estimate_guidance(corpus_pending, corpus_stored, model=model)
        )
        _print_estimate(
            sample_path.name, estimate_guidance(sample_pending, sample_stored, model=model)
        )
        print(f"  enforced budget: ${budget:.2f}")
        if not args.live:
            print(f"No call was made. Pass --live with {LIVE_FLAG}=1 to run it.")
            return 0
        if environment.get(LIVE_FLAG, "") != "1":
            print(f"A live run requires {LIVE_FLAG}=1.", file=sys.stderr)
            return 2

        sender = transport if transport is not None else OpenAICompatibleClient.from_env()
        client = MeteredClient(PathGuardTransport(sender), budget_usd=budget)
        corpus_stored, first = _run_pass(
            corpus_path.name,
            corpus_pending,
            corpus_stored,
            client,
            corpus_path,
            router=router,
            today=run_date,
        )
        # The samples take the corpus answers as they are now, guidance included.
        sample_stored = sample_state(corpus_stored)
        _, second = _run_pass(
            sample_path.name,
            out_of_date(sample_stored, samples),
            sample_stored,
            client,
            sample_path,
            router=router,
            today=run_date,
        )
        print(f"Total: {client.calls} calls, ${client.spent_usd:.4f}")
        clean = not (
            first.failures
            or second.failures
            or first.stopped_for_budget
            or second.stopped_for_budget
        )
        return 0 if clean else 1
    except (
        CorpusClassificationError,
        CorpusError,
        ClassificationError,
        SampleScansError,
        UnpricedModelError,
        ValueError,
    ) as exc:
        print(short_reason(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
