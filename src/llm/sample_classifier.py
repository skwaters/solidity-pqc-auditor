"""Store what a model says about each finding in the Auditor page's samples.

The Auditor page scans in the browser and calls no model. Its samples are fixed files,
so a model's answer about each of their findings can be stored once and shown beside
the scanner's result:

    website/data/sample_classifications.json

Each stored answer names its finding as ``<sample>:<line>:<pattern>`` and carries a
SHA-256 of the source text the finding quotes. The page shows an answer only when the
text its own scan quotes has that digest.

A sample finding that is also a finding of the tracked corpus (the same file text,
line, pattern and quoted source) takes the answer stored for the corpus in
``website/data/classified_findings.json``. So the Auditor page and the Findings page
say the same about the same line, and only the other findings are sent to a model.

A migration difficulty is the scanner's wherever the signer answer of the sample's own
scan settles it. A model's estimate is kept only where the scanner settles none.

Print what is stored, what would be taken from the corpus and what a run may cost (no
call is made, and nothing is written):

    python -m llm.sample_classifier

Take the corpus answers, apply what the scanner settles and drop out-of-date answers
(no call is made):

    python -m llm.sample_classifier --refresh

Classify the findings that still have no answer. A live run is metered, so it needs
both switches and stops at a budget:

    PQC_LIVE_LLM_CLASSIFY=1 python -m llm.sample_classifier --live --budget-usd 0.25

Only repository-relative paths and the samples' public source text are sent to the model.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path

from corpus.index import FindingsIndex, load_findings_index
from corpus.manifest import CorpusError
from llm.classifier import (
    ClassificationError,
    ModelRouterConfig,
    OpenAICompatibleClient,
    SinkMatch,
    load_router_config_from_env,
    select_model,
)
from llm.corpus_classifier import (
    DEFAULT_INDEX,
    DEFAULT_MANIFEST,
    LIVE_FLAG,
    ClassifiedFindings,
    CorpusClassificationError,
    DifficultySource,
    PathGuardTransport,
    PlannedSink,
    RunOutcome,
    StoredClassification,
    StoredModelUsage,
    classify_planned,
    context_digest,
    estimate_run,
    live_run_allowed,
    load_classified,
    plan_sinks,
    scanner_difficulty,
    short_reason,
    write_classified,
)
from llm.corpus_classifier import DEFAULT_OUTPUT as CORPUS_ANSWERS
from llm.metered import CompletionTransport, MeteredClient, ModelUsage, validate_budget
from pipeline.sample_scans import (
    SAMPLES_DIR,
    SHOWN_UNDER,
    SampleScansError,
    sample_names,
    scan_sample_sinks,
)
from schemas.audit_schema import signer_fields

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "website" / "data" / "sample_classifications.json"
# A run here classifies a handful of findings, so its default budget is small.
DEFAULT_SAMPLE_BUDGET_USD = 0.25


def sample_finding_id(name: str, line_number: int, matched_pattern: str) -> str:
    """Return the name a sample finding is stored under. The page builds the same text."""
    return f"{name}:{line_number}:{matched_pattern}"


def plan_sample_sinks(
    samples_dir: Path = SAMPLES_DIR,
    *,
    shown_under: str = SHOWN_UNDER,
    router: ModelRouterConfig | None = None,
) -> list[PlannedSink]:
    """Scan every sample as the page does and name each finding.

    Raises:
        SampleScansError: The samples cannot be read.
        CorpusClassificationError: Two findings of one sample share a line and a pattern.
    """
    routing = router or ModelRouterConfig()
    planned: list[PlannedSink] = []
    for name in sample_names(samples_dir):
        for found in scan_sample_sinks(samples_dir / name, f"{shown_under}/{name}"):
            sink: SinkMatch = dict(found)
            pattern = str(sink["matched_pattern"])
            planned.append(
                PlannedSink(
                    finding_id=sample_finding_id(name, int(sink["line_number"]), pattern),
                    sink=sink,
                    model=select_model(pattern, str(sink["context_window"]), routing),
                )
            )
    ids = [item.finding_id for item in planned]
    if len(set(ids)) != len(ids):
        raise CorpusClassificationError("two findings of one sample share a line and a pattern")
    return planned


def _digest(item: PlannedSink) -> str:
    return context_digest(str(item.sink["context_window"]))


def _same_file(one: Path, other: Path) -> bool:
    try:
        return one.read_bytes() == other.read_bytes()
    except OSError:
        return False


def _with_scanner_difficulty(
    item: PlannedSink, answer: StoredClassification
) -> StoredClassification | None:
    """Return a model's answer as the stored answer of a sample finding.

    The difficulty is the scanner's where the sample's own signer answer settles it.
    Where it settles none, the answer must hold a model's own difficulty: one that only
    holds a settled value has lost the model's, and ``None`` is returned.
    """
    settled = scanner_difficulty(signer_fields(item.sink)["signer_support"])
    if settled is None and answer.difficulty_by is not DifficultySource.MODEL:
        return None
    return StoredClassification.model_validate(
        {
            **answer.model_dump(),
            "finding_id": item.finding_id,
            "context_sha256": _digest(item),
            "migration_difficulty": answer.migration_difficulty if settled is None else settled[0],
            "difficulty_by": DifficultySource.MODEL
            if settled is None
            else DifficultySource.SCANNER,
            "difficulty_reason": "" if settled is None else settled[1],
        }
    )


def corpus_answers(
    samples: Sequence[PlannedSink],
    corpus: Sequence[PlannedSink],
    stored: ClassifiedFindings,
    *,
    root: Path = ROOT,
) -> dict[str, StoredClassification]:
    """Return the stored corpus answer of each sample finding that is a corpus finding.

    A sample finding is a corpus finding when a tracked file has the same bytes as the
    sample and holds a finding on the same line, with the same pattern and the same
    quoted source. An answer made about other text is never taken.
    """
    by_id = {entry.finding_id: entry for entry in stored.classifications}
    taken: dict[str, StoredClassification] = {}
    for sample in samples:
        for tracked in corpus:
            answer = by_id.get(tracked.finding_id)
            if (
                answer is None
                or answer.context_sha256 != _digest(tracked)
                or _digest(tracked) != _digest(sample)
                or tracked.sink["line_number"] != sample.sink["line_number"]
                or tracked.sink["matched_pattern"] != sample.sink["matched_pattern"]
                or not _same_file(
                    root / str(tracked.sink["file_path"]), root / str(sample.sink["file_path"])
                )
            ):
                continue
            fitted = _with_scanner_difficulty(sample, answer)
            if fitted is not None:
                taken[sample.finding_id] = fitted
                break
    return taken


def refresh(
    previous: ClassifiedFindings | None,
    samples: Sequence[PlannedSink],
    from_corpus: Mapping[str, StoredClassification],
    *,
    today: str,
) -> ClassifiedFindings:
    """Return the stored file as it should be now, without a model call.

    In the order of the samples: a finding takes its corpus answer when it has one.
    Otherwise it keeps its own stored answer, with the difficulty the scanner settles
    now, as long as the source it quotes has not changed. A finding with neither is left
    out, for a live run to classify. The date changes only when the answers do.
    """
    own = (
        {} if previous is None else {entry.finding_id: entry for entry in previous.classifications}
    )
    answers: list[StoredClassification] = []
    for item in samples:
        answer = from_corpus.get(item.finding_id)
        kept = own.get(item.finding_id)
        if answer is None and kept is not None and kept.context_sha256 == _digest(item):
            answer = _with_scanner_difficulty(item, kept)
        if answer is not None:
            answers.append(answer)
    unchanged = previous is not None and previous.classifications == answers
    return ClassifiedFindings(
        generated_on=previous.generated_on if previous is not None and unchanged else today,
        usage=[] if previous is None else previous.usage,
        cost_usd=0.0 if previous is None else previous.cost_usd,
        classifications=answers,
    )


def pending_samples(
    stored: ClassifiedFindings, samples: Sequence[PlannedSink]
) -> list[PlannedSink]:
    """Return the sample findings that have no stored answer."""
    done = {entry.finding_id for entry in stored.classifications}
    return [item for item in samples if item.finding_id not in done]


def add_run(
    stored: ClassifiedFindings,
    outcome: RunOutcome,
    usage: Mapping[str, ModelUsage],
    samples: Sequence[PlannedSink],
    *,
    today: str,
) -> ClassifiedFindings:
    """Return the stored file with a run's answers and what the run spent added."""
    answers = {entry.finding_id: entry for entry in stored.classifications}
    answers.update({entry.finding_id: entry for entry in outcome.classified})
    totals = {
        record.model: ModelUsage(
            calls=record.calls,
            prompt_tokens=record.prompt_tokens,
            completion_tokens=record.completion_tokens,
            cost_usd=record.cost_usd,
        )
        for record in stored.usage
    }
    for model, spent in usage.items():
        total = totals.setdefault(model, ModelUsage())
        total.calls += spent.calls
        total.prompt_tokens += spent.prompt_tokens
        total.completion_tokens += spent.completion_tokens
        total.cost_usd += spent.cost_usd
    records = [
        StoredModelUsage(
            model=model,
            calls=total.calls,
            prompt_tokens=total.prompt_tokens,
            completion_tokens=total.completion_tokens,
            cost_usd=round(total.cost_usd, 6),
        )
        for model, total in sorted(totals.items())
    ]
    return ClassifiedFindings(
        generated_on=today if outcome.classified else stored.generated_on,
        usage=records,
        cost_usd=round(sum(record.cost_usd for record in records), 6),
        classifications=[
            answers[item.finding_id] for item in samples if item.finding_id in answers
        ],
    )


def _corpus_side(
    manifest: Path, index: FindingsIndex, answers: Path, router: ModelRouterConfig
) -> tuple[list[PlannedSink], ClassifiedFindings]:
    stored = (
        load_classified(answers)
        if answers.is_file()
        else ClassifiedFindings(generated_on=date.min.isoformat())
    )
    return plan_sinks(manifest, index, router=router), stored


def _print_state(
    stored: ClassifiedFindings,
    samples: Sequence[PlannedSink],
    from_corpus: Mapping[str, StoredClassification],
    pending: Sequence[PlannedSink],
) -> None:
    by_scanner = sum(
        entry.difficulty_by is DifficultySource.SCANNER for entry in stored.classifications
    )
    print(f"Sample findings: {len(samples)}")
    print(f"  with a stored answer: {len(stored.classifications)}")
    print(f"  answer taken from the tracked corpus: {len(from_corpus)}")
    print(f"  difficulty settled by the scanner: {by_scanner}")
    print(f"  with no answer yet: {len(pending)}")


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    transport: CompletionTransport | None = None,
    today: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Store what a model says about each finding in the Auditor page's samples."
    )
    parser.add_argument("--samples", type=Path, default=SAMPLES_DIR, help="Folder of the samples")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Corpus manifest")
    parser.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="Stored findings index")
    parser.add_argument(
        "--corpus-answers",
        type=Path,
        default=CORPUS_ANSWERS,
        help="Stored classifications of the tracked corpus",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="File to write")
    parser.add_argument(
        "--refresh",
        action="store_true",
        help=(
            "Take the corpus answers, apply what the scanner settles, drop out-of-date "
            "answers, and exit. No call is made."
        ),
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help=f"Call a live model. Requires {LIVE_FLAG}=1 and LLM_API_KEY.",
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=DEFAULT_SAMPLE_BUDGET_USD,
        help="Stop before this many US dollars are spent",
    )
    args = parser.parse_args(argv)
    environment = os.environ if env is None else env
    output: Path = args.output.resolve()
    run_date = today or date.today().isoformat()

    try:
        budget = validate_budget(args.budget_usd)
        router = load_router_config_from_env()
        samples = plan_sample_sinks(args.samples.resolve(), router=router)
        corpus, corpus_stored = _corpus_side(
            args.manifest.resolve(),
            load_findings_index(args.index.resolve()),
            args.corpus_answers.resolve(),
            router,
        )
        from_corpus = corpus_answers(samples, corpus, corpus_stored)
        previous = load_classified(output) if output.is_file() else None
        stored = refresh(previous, samples, from_corpus, today=run_date)
        pending = pending_samples(stored, samples)
        _print_state(stored, samples, from_corpus, pending)

        if args.refresh:
            write_classified(stored, output)
            print(f"Wrote {output.name}. No call was made.")
            return 0
        estimate = estimate_run(pending)
        print(
            f"  one call per finding: {estimate.finding_count} calls, "
            f"${estimate.one_call_usd:.4f}; ceiling with every retry: "
            f"{estimate.ceiling_calls} calls, ${estimate.ceiling_usd:.2f}"
        )
        print(f"  enforced budget: ${budget:.2f}")
        if not args.live:
            print(f"No call was made. Pass --live with {LIVE_FLAG}=1 to run it.")
            return 0
        if not live_run_allowed(args.live, environment):
            print(f"A live run requires {LIVE_FLAG}=1.", file=sys.stderr)
            return 2
        if not pending:
            write_classified(stored, output)
            print("Every sample finding already has an answer.")
            return 0

        sender = transport if transport is not None else OpenAICompatibleClient.from_env()
        client = MeteredClient(PathGuardTransport(sender), budget_usd=budget)
        os.chdir(ROOT)

        def store(so_far: RunOutcome) -> ClassifiedFindings:
            written = add_run(stored, so_far, client.usage, samples, today=run_date)
            write_classified(written, output)
            return written

        # The file is written after every finding, so a run that is cut short keeps
        # the answers it has paid for.
        outcome = classify_planned(pending, client, router=router, checkpoint=store)
        written = store(outcome)
        print(f"Classified {len(outcome.classified)} findings in {client.calls} calls")
        for model, spent in sorted(client.usage.items()):
            print(f"  {model}: {spent.calls} calls, ${spent.cost_usd:.4f}")
        print(f"  total: ${client.spent_usd:.4f}")
        for finding_id, reason in outcome.failures:
            print(f"  failed: {finding_id}: {reason}")
        if outcome.stopped_for_budget:
            print(f"  stopped at the budget with {len(outcome.not_attempted)} not attempted")
        print(f"Wrote {output.name}: {len(written.classifications)} answers")
        return 0 if not outcome.failures and not outcome.stopped_for_budget else 1
    except (
        CorpusClassificationError,
        CorpusError,
        ClassificationError,
        SampleScansError,
        ValueError,
    ) as exc:
        print(short_reason(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
