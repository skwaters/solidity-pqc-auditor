"""Homepage benchmark figures: the published data file, its schema, and the page that reads it."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from evals.heldout import (
    LABEL_KINDS,
    HeldoutMetrics,
    SourceRole,
    format_rate,
    run_heldout_eval,
    score_source,
)
from evals.metrics import EvalMetrics, FileEvalResult, aggregate_metrics, format_percent
from evals.run_eval import run_golden_eval
from evals.website_benchmarks import (
    DEFAULT_OUTPUT,
    CountedRate,
    GoldenBenchmark,
    HeldoutBenchmark,
    WebsiteBenchmarks,
    WebsiteBenchmarksError,
    build_website_benchmarks,
    counted_rate,
    display_rate,
    golden_benchmark,
    heldout_benchmark,
    load_website_benchmarks,
    main,
    render_website_benchmarks,
    write_website_benchmarks,
)
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
README = REPO_ROOT / "README.md"
EXPECTED_SINKS = REPO_ROOT / "evals" / "golden_dataset" / "expected_sinks.json"
REGENERATE = "run: python evals/website_benchmarks.py"

RATE_IDS = (
    "heldout-recall",
    "heldout-precision",
    "golden-recall",
    "golden-control",
    "golden-citation",
)


def _rate(numerator: int, denominator: int) -> dict[str, Any]:
    return {
        "rate": display_rate(numerator, denominator),
        "numerator": numerator,
        "denominator": denominator,
    }


def _golden_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "fixtures": ["A.sol", "B.sol", "Control.sol"],
        "control_fixtures": ["Control.sol"],
        "file_recall": _rate(2, 2),
        "control_false_positives": _rate(0, 1),
        "citation_accuracy": _rate(5, 5),
    }
    payload.update(overrides)
    return payload


def _heldout_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "source_count": 3,
        "control_count": 1,
        "sink_recall": _rate(3, 5),
        "sink_precision": _rate(3, 4),
        "missed_by_kind": {"ERC1271": 2},
    }
    payload.update(overrides)
    return payload


def _file_result(
    name: str,
    *,
    control: bool = False,
    exclude_from_recall: bool = False,
    finding_count: int = 1,
    detected: bool = True,
    citation_valid: int | None = None,
) -> FileEvalResult:
    return FileEvalResult(
        file_name=name,
        finding_count=finding_count,
        control=control,
        exclude_from_recall=exclude_from_recall,
        true_positive=(not control) and detected,
        false_positive=control and finding_count > 0,
        false_negative=(not control) and (not exclude_from_recall) and not detected,
        citation_valid_count=finding_count if citation_valid is None else citation_valid,
        citation_total=finding_count,
    )


def _section(html: str) -> str:
    """Return the homepage benchmarks section."""
    start = html.index('<section class="section" id="benchmarks">')
    return html[start : html.index("</section>", start)]


# --- CountedRate -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("numerator", "denominator", "expected"),
    [(0, 0, "n/a"), (0, 1, "0%"), (1, 1, "100%"), (31, 43, "72%"), (1, 3, "33%")],
)
def test_display_rate(numerator: int, denominator: int, expected: str) -> None:
    assert display_rate(numerator, denominator) == expected
    assert counted_rate(numerator, denominator) == CountedRate(
        rate=expected, numerator=numerator, denominator=denominator
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"rate": "0%", "numerator": -1, "denominator": 1},
        {"rate": "n/a", "numerator": 0, "denominator": -1},
        {"rate": "200%", "numerator": 2, "denominator": 1},
        {"rate": "73%", "numerator": 31, "denominator": 43},
        {"rate": "", "numerator": 31, "denominator": 43},
        {"rate": "0%", "numerator": 0, "denominator": 0},
        {"rate": 72, "numerator": 31, "denominator": 43},
        {"rate": None, "numerator": 31, "denominator": 43},
        {"rate": "72%", "numerator": None, "denominator": 43},
        {"rate": "72%", "numerator": "many", "denominator": 43},
        {"rate": "72%", "numerator": 31.5, "denominator": 43},
    ],
)
def test_counted_rate_rejects_invalid_values(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        CountedRate.model_validate(payload)


@pytest.mark.parametrize("field_name", ["rate", "numerator", "denominator"])
def test_counted_rate_requires_every_field(field_name: str) -> None:
    payload = _rate(1, 2)
    del payload[field_name]
    with pytest.raises(ValidationError):
        CountedRate.model_validate(payload)


def test_counted_rate_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        CountedRate.model_validate({**_rate(1, 2), "percent": 50})


# --- GoldenBenchmark ---------------------------------------------------------------


def test_golden_benchmark_accepts_a_valid_payload() -> None:
    golden = GoldenBenchmark.model_validate(_golden_payload())
    assert golden.control_fixtures == ["Control.sol"]
    assert golden.file_recall.rate == "100%"


def test_golden_benchmark_defaults_to_no_controls_when_omitted() -> None:
    payload = _golden_payload(control_false_positives=_rate(0, 0))
    del payload["control_fixtures"]
    assert GoldenBenchmark.model_validate(payload).control_fixtures == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"fixtures": []},
        {"fixtures": None},
        {"fixtures": "A.sol"},
        {"fixtures": ["A.sol", "", "Control.sol"]},
        {"fixtures": ["A.sol", "   ", "Control.sol"]},
        {"fixtures": ["A.sol", "A.sol", "Control.sol"]},
        {"control_fixtures": ["Other.sol"]},
        {"control_fixtures": None},
        {"file_recall": None},
        {"file_recall": {"rate": "50%", "numerator": 2, "denominator": 2}},
    ],
)
def test_golden_benchmark_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        GoldenBenchmark.model_validate(_golden_payload(**overrides))


@pytest.mark.parametrize(
    "field_name", ["fixtures", "file_recall", "control_false_positives", "citation_accuracy"]
)
def test_golden_benchmark_requires_its_fields(field_name: str) -> None:
    payload = _golden_payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        GoldenBenchmark.model_validate(payload)


def test_golden_benchmark_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        GoldenBenchmark.model_validate(_golden_payload(sink_recall=_rate(1, 1)))


# --- HeldoutBenchmark --------------------------------------------------------------


def test_heldout_benchmark_accepts_a_valid_payload() -> None:
    heldout = HeldoutBenchmark.model_validate(_heldout_payload())
    assert heldout.missed_by_kind == {"ERC1271": 2}
    assert heldout.sink_recall.rate == "60%"


def test_heldout_benchmark_defaults_to_no_misses_when_omitted() -> None:
    payload = _heldout_payload(sink_recall=_rate(5, 5))
    del payload["missed_by_kind"]
    assert HeldoutBenchmark.model_validate(payload).missed_by_kind == {}


def test_heldout_benchmark_rejects_omitted_misses_when_recall_is_partial() -> None:
    payload = _heldout_payload()
    del payload["missed_by_kind"]
    with pytest.raises(ValidationError, match="add up"):
        HeldoutBenchmark.model_validate(payload)


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_count": 0},
        {"source_count": -1},
        {"source_count": None},
        {"control_count": -1},
        {"control_count": 4},
        {"control_count": None},
        {"missed_by_kind": {"KECCAK": 2}},
        {"missed_by_kind": {"ERC1271": 2, "ECDSA": 0}},
        {"missed_by_kind": {"ERC1271": 3, "ECDSA": -1}},
        {"missed_by_kind": {"ERC1271": 1}},
        {"missed_by_kind": {"ERC1271": 3}},
        {"missed_by_kind": {}},
        {"missed_by_kind": ["ERC1271"]},
        {"sink_recall": None},
        {"sink_precision": {"rate": "75%", "numerator": 3}},
    ],
)
def test_heldout_benchmark_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        HeldoutBenchmark.model_validate(_heldout_payload(**overrides))


@pytest.mark.parametrize(
    "field_name", ["source_count", "control_count", "sink_recall", "sink_precision"]
)
def test_heldout_benchmark_requires_its_fields(field_name: str) -> None:
    payload = _heldout_payload()
    del payload[field_name]
    with pytest.raises(ValidationError):
        HeldoutBenchmark.model_validate(payload)


def test_heldout_benchmark_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        HeldoutBenchmark.model_validate(_heldout_payload(f1="80%"))


# --- WebsiteBenchmarks -------------------------------------------------------------


def test_website_benchmarks_round_trip_through_json() -> None:
    benchmarks = WebsiteBenchmarks.model_validate(
        {"golden": _golden_payload(), "heldout": _heldout_payload()}
    )
    assert WebsiteBenchmarks.model_validate_json(benchmarks.model_dump_json()) == benchmarks
    assert WebsiteBenchmarks.model_validate_json(render_website_benchmarks(benchmarks)) == (
        benchmarks
    )


@pytest.mark.parametrize("field_name", ["golden", "heldout"])
def test_website_benchmarks_require_both_sections(field_name: str) -> None:
    payload = {"golden": _golden_payload(), "heldout": _heldout_payload()}
    del payload[field_name]
    with pytest.raises(ValidationError):
        WebsiteBenchmarks.model_validate(payload)


def test_website_benchmarks_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        WebsiteBenchmarks.model_validate(
            {"golden": _golden_payload(), "heldout": _heldout_payload(), "live": {}}
        )


# --- Building figures from eval results --------------------------------------------


def test_golden_benchmark_counts_files_not_sinks() -> None:
    metrics = aggregate_metrics(
        [
            _file_result("A.sol", finding_count=6),
            _file_result("B.sol", finding_count=0, detected=False),
            _file_result("C.sol", finding_count=2, citation_valid=1),
            _file_result("Control.sol", control=True, finding_count=0),
        ]
    )
    golden = golden_benchmark(metrics)
    assert golden.fixtures == ["A.sol", "B.sol", "C.sol", "Control.sol"]
    assert golden.control_fixtures == ["Control.sol"]
    assert golden.file_recall == counted_rate(2, 3)
    assert golden.control_false_positives == counted_rate(0, 1)
    assert golden.citation_accuracy == counted_rate(7, 8)
    assert golden.file_recall.rate == format_percent(metrics.deterministic_sink_recall)
    assert golden.citation_accuracy.rate == format_percent(metrics.citation_line_number_accuracy)


def test_golden_benchmark_counts_a_control_with_findings() -> None:
    metrics = aggregate_metrics(
        [
            _file_result("A.sol"),
            _file_result("Clean.sol", control=True, finding_count=0),
            _file_result("Noisy.sol", control=True, finding_count=2),
        ]
    )
    golden = golden_benchmark(metrics)
    assert golden.control_false_positives == counted_rate(1, 2)
    assert golden.control_false_positives.rate == format_percent(
        metrics.control_false_positive_rate
    )


def test_golden_benchmark_leaves_excluded_files_out_of_recall() -> None:
    metrics = aggregate_metrics(
        [
            _file_result("A.sol"),
            _file_result("Skipped.sol", exclude_from_recall=True, finding_count=0, detected=False),
        ]
    )
    golden = golden_benchmark(metrics)
    assert golden.file_recall == counted_rate(1, 1)
    assert golden.fixtures == ["A.sol", "Skipped.sol"]


def test_golden_benchmark_reports_undefined_rates_as_not_available() -> None:
    golden = golden_benchmark(aggregate_metrics([_file_result("A.sol", finding_count=0)]))
    assert golden.control_false_positives == counted_rate(0, 0)
    assert golden.control_false_positives.rate == "n/a"
    assert golden.citation_accuracy.rate == "n/a"


def test_heldout_benchmark_counts_sinks_sources_and_misses() -> None:
    metrics = HeldoutMetrics(
        sources=(
            score_source(
                source_id="lib",
                role=SourceRole.LIBRARY.value,
                labelled=[(1, "ECRECOVER"), (2, "ERC1271"), (3, "ERC1271"), (4, "P256")],
                found=[(1, "ECRECOVER"), (9, "RSA")],
            ),
            score_source(source_id="c", role=SourceRole.CONTROL.value, labelled=[], found=[]),
        )
    )
    heldout = heldout_benchmark(metrics)
    assert heldout.source_count == 2
    assert heldout.control_count == 1
    assert heldout.sink_recall == counted_rate(1, 4)
    assert heldout.sink_precision == counted_rate(1, 2)
    assert heldout.missed_by_kind == {"ERC1271": 2, "P256": 1}
    assert heldout.sink_recall.rate == format_rate(metrics.recall)
    assert heldout.sink_precision.rate == format_rate(metrics.precision)


def test_heldout_benchmark_with_full_recall_has_no_misses() -> None:
    metrics = HeldoutMetrics(
        sources=(
            score_source(
                source_id="lib",
                role=SourceRole.LIBRARY.value,
                labelled=[(1, "ECDSA")],
                found=[(1, "ECDSA")],
            ),
        )
    )
    heldout = heldout_benchmark(metrics)
    assert heldout.missed_by_kind == {}
    assert heldout.control_count == 0
    assert heldout.sink_recall.rate == "100%"


def test_heldout_benchmark_reports_undefined_rates_as_not_available() -> None:
    metrics = HeldoutMetrics(
        sources=(score_source(source_id="c", role="control", labelled=[], found=[]),)
    )
    heldout = heldout_benchmark(metrics)
    assert heldout.sink_recall == counted_rate(0, 0)
    assert heldout.sink_precision.rate == "n/a"


def test_build_uses_the_eval_results_it_is_given() -> None:
    golden = aggregate_metrics([_file_result("Only.sol")])
    heldout = HeldoutMetrics(
        sources=(
            score_source(source_id="s", role="library", labelled=[(1, "RSA")], found=[(1, "RSA")]),
        )
    )
    benchmarks = build_website_benchmarks(golden=golden, heldout=heldout)
    assert benchmarks.golden.fixtures == ["Only.sol"]
    assert benchmarks.heldout.sink_recall == counted_rate(1, 1)


# --- Reading and writing the file --------------------------------------------------


def test_write_then_load_returns_the_same_figures(tmp_path: Path) -> None:
    benchmarks = WebsiteBenchmarks.model_validate(
        {"golden": _golden_payload(), "heldout": _heldout_payload()}
    )
    path = tmp_path / "nested" / "benchmarks.json"
    write_website_benchmarks(benchmarks, path)
    assert load_website_benchmarks(path) == benchmarks
    assert path.read_text(encoding="utf-8").endswith("}\n")


def test_load_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(WebsiteBenchmarksError, match="not found"):
        load_website_benchmarks(tmp_path / "nope.json")


@pytest.mark.parametrize("content", ["", "{not json", "[]", "{}", '{"golden": 1, "heldout": 2}'])
def test_load_invalid_file_raises(tmp_path: Path, content: str) -> None:
    path = tmp_path / "benchmarks.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(WebsiteBenchmarksError, match="invalid website benchmarks"):
        load_website_benchmarks(path)


def test_cli_writes_the_measured_figures(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "benchmarks.json"
    assert main(["--output", str(path)]) == 0
    assert load_website_benchmarks(path) == build_website_benchmarks()
    output = capsys.readouterr().out
    assert f"Wrote {path}" in output
    assert "held-out sink recall:" in output


# --- The published file ------------------------------------------------------------


def test_published_file_matches_fresh_evals() -> None:
    """Scanner, fixture or label changes must update the website figures in the same change."""
    fresh = build_website_benchmarks()
    assert load_website_benchmarks() == fresh, REGENERATE
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_website_benchmarks(fresh), (
        REGENERATE
    )


def test_published_heldout_figures_match_a_fresh_heldout_run() -> None:
    metrics = run_heldout_eval()
    heldout = load_website_benchmarks().heldout
    assert heldout.sink_recall.rate == format_rate(metrics.recall), REGENERATE
    assert heldout.sink_recall.numerator == metrics.true_positives, REGENERATE
    assert heldout.sink_recall.denominator == metrics.labelled, REGENERATE
    assert heldout.sink_precision.rate == format_rate(metrics.precision), REGENERATE
    assert heldout.sink_precision.numerator == metrics.true_positives, REGENERATE
    assert heldout.sink_precision.denominator == metrics.reported, REGENERATE
    assert heldout.source_count == len(metrics.sources), REGENERATE
    assert heldout.control_count == sum(
        1 for source in metrics.sources if source.role == "control"
    ), REGENERATE
    assert sum(heldout.missed_by_kind.values()) == metrics.false_negatives, REGENERATE


def test_published_golden_figures_match_a_fresh_golden_run() -> None:
    metrics: EvalMetrics = run_golden_eval()
    golden = load_website_benchmarks().golden
    assert golden.file_recall.rate == format_percent(metrics.deterministic_sink_recall)
    assert golden.control_false_positives.rate == format_percent(
        metrics.control_false_positive_rate
    )
    assert golden.citation_accuracy.rate == format_percent(metrics.citation_line_number_accuracy)
    assert golden.citation_accuracy.denominator == sum(f.finding_count for f in metrics.files)


def test_published_golden_fixtures_match_the_expected_sinks_file() -> None:
    expectations = json.loads(EXPECTED_SINKS.read_text(encoding="utf-8"))
    golden = load_website_benchmarks().golden
    assert golden.fixtures == sorted(expectations)
    assert golden.control_fixtures == sorted(
        name for name, expectation in expectations.items() if expectation["control"]
    )
    scored = len(golden.fixtures) - len(golden.control_fixtures)
    assert golden.file_recall.denominator == scored
    assert golden.control_false_positives.denominator == len(golden.control_fixtures)


def test_published_figures_agree_with_the_readme() -> None:
    readme = README.read_text(encoding="utf-8")
    published = load_website_benchmarks()
    recall, precision = published.heldout.sink_recall, published.heldout.sink_precision
    assert (
        f"| Sink recall | {recall.rate} "
        f"| {recall.numerator} of {recall.denominator} labelled sinks reported |"
    ) in readme
    assert (
        f"| Sink precision | {precision.rate} "
        f"| {precision.numerator} of {precision.denominator} findings match a label |"
    ) in readme
    assert (
        f"| Sources | {published.heldout.source_count} "
        f"| {published.heldout.control_count} are controls with no sinks |"
    ) in readme
    golden = published.golden
    assert f"| Deterministic sink recall | 100% | {golden.file_recall.rate} |" in readme
    assert (
        f"| Control contract false positives | 0% | {golden.control_false_positives.rate} |"
    ) in readme
    assert f"| Citation line-number accuracy | 100% | {golden.citation_accuracy.rate} |" in readme
    for name in golden.fixtures:
        assert f"`{name}`" in readme


# --- The homepage ------------------------------------------------------------------


def test_homepage_no_longer_describes_the_three_fixture_set() -> None:
    """Regression: the page named three fixtures and showed an unqualified 100% recall."""
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    assert "OpenZeppelin ECDSA, Safe, and an ERC-20 control" not in html
    assert "Measured on the golden contracts" not in html
    assert "Deterministic sink recall on scored fixtures" not in html


def test_homepage_benchmark_section_holds_no_typed_in_figures() -> None:
    section = _section((WEBSITE / "index.html").read_text(encoding="utf-8"))
    assert re.search(r"\d+\s*%", section) is None
    assert re.search(r"\d+ of \d+", section) is None
    assert ".sol" not in section


def test_homepage_reads_figures_from_the_data_file() -> None:
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert f'"data/{DEFAULT_OUTPUT.name}"' in script
    assert DEFAULT_OUTPUT.parent == WEBSITE / "data"
    for prefix in RATE_IDS:
        assert f'id="{prefix}-rate"' in html
        assert f'id="{prefix}-count"' in html
        assert f'"{prefix}"' in script
    for element_id in ("heldout-source-count", "heldout-control-count", "golden-fixtures"):
        assert f'id="{element_id}"' in html
        assert f'"#{element_id}"' in script
    for key in (
        "sink_recall",
        "sink_precision",
        "source_count",
        "control_count",
        "file_recall",
        "control_false_positives",
        "citation_accuracy",
        "control_fixtures",
        "fixtures",
    ):
        assert f".{key}" in script


def test_homepage_script_only_reads_keys_the_data_file_has() -> None:
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    published = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    for section_name, section in published.items():
        used = set(re.findall(rf"\b{section_name}\.([a-z_]+)", script))
        assert used, section_name
        assert used <= set(section), section_name


def test_homepage_has_loading_and_error_states() -> None:
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert 'id="benchmarks-status"' in html
    assert "Loading stored benchmark results." in html
    assert "The stored benchmark figures could not be loaded." in script


def test_homepage_states_how_each_benchmark_is_scored() -> None:
    section = _section((WEBSITE / "index.html").read_text(encoding="utf-8"))
    assert "scored per sink" in section
    assert "scored per file" in section
    assert "at least one expected sink" in section
    assert "the files the scanner rules were written against" in section
    assert "rules were not written against" in section
    assert section.index("scored per sink") < section.index("scored per file")
    assert "evals/heldout_dataset/README.md" in section


def test_homepage_lists_missed_kinds_from_the_data_file() -> None:
    """Regression: the page named one missed kind in prose, which went stale as the set grew."""
    section = _section((WEBSITE / "index.html").read_text(encoding="utf-8"))
    script = (WEBSITE / "index.js").read_text(encoding="utf-8")
    assert 'id="heldout-misses"' in section
    assert 'id="heldout-missed-kinds"' in section
    assert "ERC-1271" not in section
    for kind in LABEL_KINDS:
        assert kind not in section
    assert "heldout.missed_by_kind" in script
    assert '"#heldout-missed-kinds"' in script
    assert "misses.hidden" in script


def test_published_missed_kinds_match_a_fresh_heldout_run() -> None:
    missed = {
        score.kind: score.labelled - score.detected
        for score in run_heldout_eval().by_kind()
        if score.labelled > score.detected
    }
    assert load_website_benchmarks().heldout.missed_by_kind == missed, REGENERATE


def test_heldout_readme_names_the_website_regeneration_step() -> None:
    text = (REPO_ROOT / "evals" / "heldout_dataset" / "README.md").read_text(encoding="utf-8")
    assert "python evals/website_benchmarks.py" in text
    assert "python evals/website_benchmarks.py" in README.read_text(encoding="utf-8")


def test_website_benchmarks_module_does_not_import_llm_sdks() -> None:
    source = (REPO_ROOT / "evals" / "website_benchmarks.py").read_text(encoding="utf-8")
    for sdk in ("openai", "anthropic", "httpx", "requests"):
        assert f"import {sdk}" not in source
        assert f"from {sdk}" not in source
