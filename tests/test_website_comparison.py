"""The Comparison page and its data file (#193).

No test makes a network call or runs a browser: the data is built from the scans
committed under ``evals/curated/``, and the page and its script are read as text.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from evals.curated_check import (
    HELD_RESULTS_PATH,
    THEIR_ORDER,
    Confidence,
    CuratedError,
    CuratedRun,
    EcdsaOrder,
    OrderOutcome,
    Outcome,
    Row,
    Split,
    TheirLabels,
    compare,
    load_labels,
    load_run,
    load_split,
    order_tally,
    tally,
    unseen,
)
from evals.website_comparison import (
    DEFAULT_OUTPUT,
    ROW_ORDER,
    SCAN_PATHS,
    ComparisonRow,
    Counts,
    OrderCounts,
    Source,
    SplitFacts,
    WebsiteComparison,
    WebsiteComparisonError,
    build_committed_website_comparison,
    build_website_comparison,
    load_website_comparison,
    main,
    render_website_comparison,
    write_website_comparison,
)
from evals.website_survey import MAX_NAME_CHARS
from pydantic import ValidationError

from deployed.survey import KeyOnlyScope, Status, Verdict
from schemas.audit_schema import SignerOrder

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
README = REPO_ROOT / "README.md"
NOTES = REPO_ROOT / "evals" / "curated" / "README.md"
REGENERATE = "run: python evals/website_comparison.py"


@pytest.fixture(scope="module")
def published() -> WebsiteComparison:
    return load_website_comparison()


@pytest.fixture(scope="module")
def payload() -> dict[str, Any]:
    """The published file as plain data, for tests that break one rule at a time."""
    loaded: dict[str, Any] = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    return loaded


@pytest.fixture(scope="module")
def labels() -> TheirLabels:
    return load_labels()


@pytest.fixture(scope="module")
def split() -> Split:
    return load_split()


@pytest.fixture(scope="module")
def runs() -> list[CuratedRun]:
    return [load_run(path) for path in SCAN_PATHS]


@pytest.fixture(scope="module")
def scans(labels: TheirLabels, split: Split, runs: list[CuratedRun]) -> list[list[Row]]:
    return [compare(labels, split, run) for run in runs]


def _changed(payload: dict[str, Any], path: list[Any], value: Any) -> dict[str, Any]:
    """A deep copy of ``payload`` with the value at ``path`` replaced."""
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    target: Any = copy
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return copy


def _without(payload: dict[str, Any], path: list[Any]) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    target: Any = copy
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]
    return copy


def _moved(payload: dict[str, Any], path: list[Any], changes: dict[str, int]) -> dict[str, Any]:
    """A deep copy with each named count under ``path`` changed by the amount given."""
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    target: Any = copy
    for key in path:
        target = target[key]
    for name, amount in changes.items():
        target[name] += amount
    return copy


# --- The published file is in step with the committed scans ---------------------------------------


def test_published_file_is_what_the_committed_scans_give(published: WebsiteComparison) -> None:
    built = build_committed_website_comparison()
    assert built == published, REGENERATE
    assert DEFAULT_OUTPUT.read_text(encoding="utf-8") == render_website_comparison(built)


def test_published_file_is_out_of_step_when_a_scan_changes(
    published: WebsiteComparison, labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    current = runs[-1]
    differing = next(r for r in current.records if r.verdict == Verdict.NO_SIGNATURE_CHECK)
    place = current.records.index(differing)
    stored = json.loads(differing.model_dump_json())
    stored["contracts"][0]["sinks"] = [
        {"source": "T.sol", "line": 1, "pattern": "ecrecover", "signer_support": "KEY_ONLY"}
    ]
    stored["verdict"] = "KEY_ONLY_PATH"
    records = [*current.records]
    records[place] = type(differing).model_validate(stored)
    changed = current.model_copy(update={"records": records})
    assert build_website_comparison(labels, split, [*runs[:-1], changed]) != published


def test_scans_are_the_four_stored_ones_in_order(
    published: WebsiteComparison, scans: list[list[Row]], split: Split
) -> None:
    assert [path.parent.name for path in SCAN_PATHS] == [
        "first_scan",
        "second_scan",
        "third_scan",
        "curated",
    ]
    assert [scan.scan for scan in published.scans] == [1, 2, 3, 4]
    for stated, rows in zip(published.scans, scans, strict=True):
        counted = tally(rows)
        assert (stated.rows, stated.settled, stated.agrees, stated.strictly) == (
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.strictly,
        )
        assert (stated.differs, stated.not_settled, stated.not_scanned) == (
            counted.differs,
            counted.not_settled,
            counted.not_scanned,
        )
    first, current = published.scans[0], published.scans[-1]
    assert (first.agrees, first.settled, first.differs) == (138, 146, 8)
    assert (current.agrees, current.settled, current.differs) == (139, 142, 3)
    for stated, rows in ((published.first_unseen, scans[0]), (published.unseen, scans[-1])):
        rest = tally(unseen(rows, split))
        assert (stated.rows, stated.settled, stated.agrees, stated.strictly, stated.differs) == (
            rest.rows,
            rest.answered,
            rest.agrees,
            rest.strictly,
            rest.differs,
        )
    assert (published.first_unseen.agrees, published.first_unseen.settled) == (131, 139)


def test_source_and_split_are_those_committed(
    published: WebsiteComparison, labels: TheirLabels, split: Split
) -> None:
    assert published.source == Source(
        repository=labels.repository,
        commit=labels.commit,
        path=labels.path,
        licence=labels.licence,
        labels=len(labels.labels),
    )
    assert published.source.labels == 433
    assert published.split == SplitFacts(
        seed=split.seed,
        open=len(split.open),
        held=len(split.held),
        seen_before=len(split.seen_before),
        held_scanned=False,
    )
    assert published.split.open + published.split.held == published.source.labels


def test_file_says_the_held_half_is_scanned_only_when_its_result_exists(
    labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    assert not HELD_RESULTS_PATH.exists()
    assert build_committed_website_comparison().split.held_scanned is False
    assert build_website_comparison(labels, split, runs).split.held_scanned is False
    assert build_website_comparison(labels, split, runs, True).split.held_scanned is True


def test_figures_by_label_and_by_confidence_are_those_of_the_current_scan(
    published: WebsiteComparison, scans: list[list[Row]]
) -> None:
    current = scans[-1]
    for stated in published.by_label:
        counted = tally([row for row in current if row.label.ecdsa_order == stated.label])
        assert (stated.rows, stated.settled, stated.agrees, stated.strictly, stated.differs) == (
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.strictly,
            counted.differs,
        )
    for part in published.by_confidence:
        counted = tally([row for row in current if row.label.confidence == part.confidence])
        assert (part.rows, part.settled, part.agrees, part.not_settled, part.not_scanned) == (
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.not_settled,
            counted.not_scanned,
        )
    low = published.by_confidence[-1]
    assert (low.confidence, low.rows, low.settled, low.agrees) == (Confidence.LOW, 32, 6, 6)


def test_order_figures_are_those_of_the_current_scan(
    published: WebsiteComparison, scans: list[list[Row]], split: Split
) -> None:
    for stated, rows in (
        (published.order, scans[-1]),
        (published.order_unseen, unseen(scans[-1], split)),
    ):
        counted = order_tally(rows)
        assert stated == OrderCounts(
            rows=counted.rows,
            read=counted.read,
            agrees=counted.agrees,
            strictly=counted.strictly,
            differs=counted.differs,
            not_read=counted.not_read,
            not_settled=counted.not_settled,
            not_scanned=counted.not_scanned,
        )
    assert (published.order.rows, published.order.read, published.order.agrees) == (13, 9, 9)
    assert (published.order_unseen.read, published.order_unseen.agrees) == (5, 5)


def test_each_row_is_its_record_beside_its_label(
    published: WebsiteComparison, scans: list[list[Row]], split: Split
) -> None:
    by_address = {row.label.address: row for row in scans[-1]}
    assert {row.address for row in published.rows} == set(split.open)
    assert len(published.rows) == len(split.open)
    for shown in published.rows:
        row = by_address[shown.address]
        record = row.record
        assert shown.label == row.label.ecdsa_order
        assert shown.confidence == row.label.confidence
        assert shown.protocol == row.label.protocol[:MAX_NAME_CHARS] + (
            "..." if len(row.label.protocol) > MAX_NAME_CHARS else ""
        )
        assert shown.status == record.status
        assert shown.verdict == record.verdict
        assert shown.key_only is record.scope
        assert shown.outcome == row.outcome
        assert shown.order is row.order
        assert set(shown.orders) == record.orders
        assert shown.seen_before is (shown.address in split.seen_before)
        assert shown.behind_proxy is (len(record.contracts) > 1)
        assert shown.name == (record.contracts[-1].name if record.contracts else "")


def test_rows_put_what_there_is_to_read_first(published: WebsiteComparison) -> None:
    assert ROW_ORDER == (
        Outcome.DIFFERS,
        Outcome.NOT_SETTLED,
        Outcome.AGREES,
        Outcome.NOT_SCANNED,
    )
    assert set(ROW_ORDER) == set(Outcome)
    outcomes = [row.outcome for row in published.rows]
    assert outcomes == sorted(outcomes, key=ROW_ORDER.index)
    assert outcomes[:4] == [Outcome.DIFFERS] * 3 + [Outcome.NOT_SETTLED]
    for outcome in ROW_ORDER:
        part = [row.address for row in published.rows if row.outcome == outcome]
        assert part == sorted(part)


def test_a_proxy_that_was_followed_is_named_for_what_is_behind_it(
    published: WebsiteComparison,
) -> None:
    usdc = next(
        row for row in published.rows if row.address == "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    )
    assert (usdc.behind_proxy, usdc.protocol) == (True, "Circle USDC")
    assert usdc.name != "FiatTokenProxy" and usdc.name != ""
    assert (usdc.order, usdc.orders) == (OrderOutcome.AGREES, [SignerOrder.CODE_FIRST])
    assert sum(row.behind_proxy for row in published.rows) == 48


def test_published_file_holds_no_local_path_no_source_text_and_no_free_text_of_theirs(
    payload: dict[str, Any],
) -> None:
    text = DEFAULT_OUTPUT.read_text(encoding="utf-8")
    for forbidden in ("/Users/", "/home/", "\\\\", "pragma solidity", "evidence", "note"):
        assert forbidden not in text
    assert set(payload) == {
        "source",
        "split",
        "scans",
        "unseen",
        "first_unseen",
        "by_label",
        "by_confidence",
        "order",
        "order_unseen",
        "rows",
    }
    assert {key for row in payload["rows"] for key in row} == {
        "address",
        "protocol",
        "label",
        "confidence",
        "name",
        "behind_proxy",
        "status",
        "verdict",
        "key_only",
        "outcome",
        "order",
        "orders",
        "seen_before",
    }


# --- Names from strangers -------------------------------------------------------------------------


def _with_protocol(labels: TheirLabels, address: str, protocol: str) -> TheirLabels:
    changed = [
        label.model_copy(update={"protocol": protocol}) if label.address == address else label
        for label in labels.labels
    ]
    return labels.model_copy(update={"labels": changed})


def test_a_long_name_of_theirs_reaches_the_file_cut(
    labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    address = split.open[0]
    long_name = "P" * 120
    built = build_website_comparison(_with_protocol(labels, address, long_name), split, runs)
    row = next(row for row in built.rows if row.address == address)
    assert row.protocol == "P" * MAX_NAME_CHARS + "..."
    assert len(row.protocol) == MAX_NAME_CHARS + 3


def test_markup_in_a_name_of_theirs_stays_text_and_a_control_character_does_not_reach_the_file(
    labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    address = split.open[0]
    markup = "<img src=x onerror=alert(1)>"
    built = build_website_comparison(_with_protocol(labels, address, markup), split, runs)
    row = next(row for row in built.rows if row.address == address)
    # The file keeps the characters. The page writes them as text (see the script tests).
    assert row.protocol == markup
    hidden = build_website_comparison(
        _with_protocol(labels, address, "A\u202eB\x00C\nD"), split, runs
    )
    shown = next(row for row in hidden.rows if row.address == address).protocol
    assert shown == "A\ufffdB\ufffdC D"
    assert all(character.isprintable() for character in shown)


def test_a_name_too_long_for_the_page_is_refused_by_the_file(payload: dict[str, Any]) -> None:
    for field in ("protocol", "name"):
        longest = _changed(payload, ["rows", 0, field], "N" * (MAX_NAME_CHARS + 3))
        assert WebsiteComparison.model_validate(longest)
        with pytest.raises(ValidationError, match=field):
            WebsiteComparison.model_validate(
                _changed(payload, ["rows", 0, field], "N" * (MAX_NAME_CHARS + 4))
            )


# --- The builder's inputs -------------------------------------------------------------------------


def test_builder_needs_a_scan(labels: TheirLabels, split: Split) -> None:
    with pytest.raises(ValueError, match="at least one scan"):
        build_website_comparison(labels, split, [])


def test_builder_refuses_a_scan_for_other_labels_or_another_half(
    labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    other = runs[-1].model_copy(update={"labels_sha256": "6" * 64})
    with pytest.raises(CuratedError, match="not for these labels"):
        build_website_comparison(labels, split, [runs[0], other])
    short = runs[0].model_copy(update={"records": runs[0].records[:-1]})
    with pytest.raises(CuratedError, match="does not hold the addresses of its half"):
        build_website_comparison(labels, split, [short, runs[-1]])


def test_builder_with_one_scan_gives_it_as_first_and_current(
    labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    built = build_website_comparison(labels, split, runs[:1])
    assert [scan.scan for scan in built.scans] == [1]
    assert built.unseen == built.first_unseen
    assert sum(row.outcome == Outcome.DIFFERS for row in built.rows) == 8
    # The first scan was stored before an order was read, so none is.
    assert built.order.read == 0 and all(row.orders == [] for row in built.rows)


def test_an_address_where_both_orders_were_read_gives_both_in_a_fixed_order(
    labels: TheirLabels, split: Split, runs: list[CuratedRun]
) -> None:
    # No stored scan holds such an address, so one line of one is turned here.
    stored = json.loads(runs[-1].model_dump_json())
    target = next(
        record
        for record in stored["records"]
        if sum(
            sink["order"] == "KEY_FIRST"
            for contract in record["contracts"]
            for sink in contract["sinks"]
        )
        >= 2
    )
    turned = next(
        sink
        for contract in target["contracts"]
        for sink in contract["sinks"]
        if sink["order"] == "KEY_FIRST"
    )
    turned["order"] = "CODE_FIRST"
    built = build_website_comparison(labels, split, [CuratedRun.model_validate(stored)])
    row = next(row for row in built.rows if row.address == target["address"])
    assert row.orders == [SignerOrder.CODE_FIRST, SignerOrder.KEY_FIRST]
    assert row.order == OrderOutcome.AGREES
    whole = build_website_comparison(labels, split, runs[-1:])
    assert built.order.agrees == whole.order.agrees
    assert built.order.strictly == whole.order.strictly - 1


# --- The file's schema ----------------------------------------------------------------------------


def test_file_round_trips_through_json(published: WebsiteComparison) -> None:
    again = WebsiteComparison.model_validate_json(published.model_dump_json())
    assert again == published
    assert render_website_comparison(again).endswith("}\n")


@pytest.mark.parametrize(
    "path",
    [
        [],
        ["source"],
        ["split"],
        ["scans", 0],
        ["unseen"],
        ["first_unseen"],
        ["by_label", 0],
        ["by_confidence", 0],
        ["order"],
        ["order_unseen"],
        ["rows", 0],
    ],
)
def test_unknown_field_is_refused(payload: dict[str, Any], path: list[Any]) -> None:
    with pytest.raises(ValidationError, match="extra"):
        WebsiteComparison.model_validate(_changed(payload, [*path, "extra"], 1))


def _field_paths(payload: dict[str, Any]) -> list[list[Any]]:
    paths: list[list[Any]] = [[key] for key in payload]
    for key in ("source", "split", "unseen", "first_unseen", "order", "order_unseen"):
        paths += [[key, field] for field in payload[key]]
    for key in ("scans", "by_label", "by_confidence", "rows"):
        paths += [[key, 0, field] for field in payload[key][0]]
    return paths


def test_every_field_is_required(payload: dict[str, Any]) -> None:
    paths = _field_paths(payload)
    assert len(paths) >= 80
    for path in paths:
        with pytest.raises(ValidationError):
            WebsiteComparison.model_validate(_without(payload, path))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["source", "repository"], ""),
        (["source", "repository"], "r" * 201),
        (["source", "commit"], "7fb177d"),
        (["source", "commit"], "7FB177D92EFE11C4D5E099964EA1B806D797292D"),
        (["source", "commit"], "7fb177d92efe11c4d5e099964ea1b806d797292d\n"),
        (["source", "path"], ""),
        (["source", "licence"], ""),
        (["source", "licence"], "l" * 41),
        (["source", "labels"], 0),
        (["split", "seed"], -1),
        (["split", "open"], 0),
        (["split", "held"], -1),
        (["split", "seen_before"], -1),
        (["split", "held_scanned"], None),
        (["scans"], []),
        (["scans", 0, "scan"], 0),
        (["scans", 0, "agrees"], -1),
        (["unseen", "rows"], -1),
        (["order", "rows"], -1),
        (["rows"], []),
        (["rows", 0, "address"], "0x" + "A" * 40),
        (["rows", 0, "address"], "0x" + "a" * 39),
        (["rows", 0, "address"], "0x" + "a" * 40 + "\n"),
        (["rows", 0, "protocol"], ""),
        (["rows", 0, "label"], "ecrecover"),
        (["rows", 0, "confidence"], "certain"),
        (["rows", 0, "status"], "SEEN"),
        (["rows", 0, "verdict"], "KEY_ONLY"),
        (["rows", 0, "key_only"], "ALL"),
        (["rows", 0, "outcome"], "MATCHES"),
        (["rows", 0, "order"], "FIRST"),
        (["rows", 0, "orders"], ["FIRST"]),
        (["rows", 0, "orders"], None),
        (["rows", 0, "seen_before"], None),
        (["rows", 0, "behind_proxy"], None),
    ],
)
def test_value_outside_its_limits_is_refused(
    payload: dict[str, Any], path: list[Any], value: Any
) -> None:
    with pytest.raises(ValidationError, match=str(path[-1])):
        WebsiteComparison.model_validate(_changed(payload, path, value))


COUNTS = {
    "rows": 10,
    "settled": 6,
    "agrees": 5,
    "strictly": 4,
    "differs": 1,
    "not_settled": 1,
    "not_scanned": 3,
}

ORDER_COUNTS = {
    "rows": 9,
    "read": 5,
    "agrees": 4,
    "strictly": 3,
    "differs": 1,
    "not_read": 1,
    "not_settled": 2,
    "not_scanned": 1,
}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"settled": 7}, "settled must be the rows that agree and the rows that differ"),
        ({"agrees": 4}, "settled must be the rows that agree and the rows that differ"),
        ({"rows": 11}, "rows must be the settled, the not settled and the not scanned"),
        ({"not_scanned": 2}, "rows must be the settled, the not settled and the not scanned"),
        ({"strictly": 6}, "more rows agree strictly than agree"),
    ],
)
def test_counts_that_do_not_add_up_are_refused(change: dict[str, int], message: str) -> None:
    assert Counts.model_validate(COUNTS).strictly == 4
    assert Counts.model_validate(COUNTS | {"strictly": 5}).strictly == 5
    with pytest.raises(ValidationError, match=message):
        Counts.model_validate(COUNTS | change)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"read": 6}, "read must be the rows that agree and the rows that differ"),
        ({"differs": 0}, "read must be the rows that agree and the rows that differ"),
        ({"rows": 10}, "rows must be the read, the not read, the not settled and the rest"),
        ({"not_read": 0}, "rows must be the read, the not read, the not settled and the rest"),
        ({"strictly": 5}, "more rows agree strictly than agree"),
    ],
)
def test_order_counts_that_do_not_add_up_are_refused(change: dict[str, int], message: str) -> None:
    assert OrderCounts.model_validate(ORDER_COUNTS | {"strictly": 4}).strictly == 4
    with pytest.raises(ValidationError, match=message):
        OrderCounts.model_validate(ORDER_COUNTS | change)


@pytest.mark.parametrize("field", sorted(COUNTS))
def test_counts_refuse_a_negative_number_and_round_trip(field: str) -> None:
    counts = Counts.model_validate(COUNTS)
    assert Counts.model_validate_json(counts.model_dump_json()) == counts
    with pytest.raises(ValidationError, match=field):
        Counts.model_validate(COUNTS | {field: -1})
    with pytest.raises(ValidationError, match="extra"):
        Counts.model_validate(COUNTS | {"extra": 1})


def test_split_refuses_more_seen_addresses_than_it_has_open() -> None:
    facts = {"seed": 1, "open": 3, "held": 2, "seen_before": 3, "held_scanned": False}
    assert SplitFacts.model_validate(facts).seen_before == 3
    with pytest.raises(ValidationError, match="more addresses were seen before"):
        SplitFacts.model_validate(facts | {"seen_before": 4})


ROW: dict[str, Any] = {
    "address": "0x" + "a" * 40,
    "protocol": "Some Protocol",
    "label": "code_check_first",
    "confidence": "high",
    "name": "Token",
    "behind_proxy": False,
    "status": "SCANNED",
    "verdict": "CONTRACT_SIGNERS_ACCEPTED",
    "key_only": None,
    "outcome": "AGREES",
    "order": "AGREES",
    "orders": ["CODE_FIRST"],
    "seen_before": False,
}

UNSCANNED_ROW = ROW | {
    "name": "",
    "status": "NOT_VERIFIED",
    "verdict": "NOT_SCANNED",
    "outcome": "NOT_SCANNED",
    "order": "NOT_SCANNED",
    "orders": [],
}


def test_row_round_trips_and_forbids_unknown_fields() -> None:
    for stored in (ROW, UNSCANNED_ROW):
        row = ComparisonRow.model_validate(stored)
        assert ComparisonRow.model_validate_json(row.model_dump_json()) == row
        with pytest.raises(ValidationError, match="extra"):
            ComparisonRow.model_validate(stored | {"extra": 1})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"verdict": "NOT_SCANNED", "outcome": "NOT_SCANNED"}, "only an address that was not"),
        ({"status": "NOT_VERIFIED"}, "only an address that was not"),
        ({"key_only": "EVERY_CHECK"}, "a key-only path, and no other verdict"),
        ({"verdict": "KEY_ONLY_PATH"}, "a key-only path, and no other verdict"),
        ({"outcome": "NOT_SCANNED"}, "the outcome NOT_SCANNED is for an address"),
        ({"outcome": "NOT_SETTLED"}, "the outcome NOT_SETTLED is for the verdict"),
        ({"verdict": "UNDETERMINED"}, "the outcome NOT_SETTLED is for the verdict"),
        ({"orders": ["KEY_FIRST", "CODE_FIRST"]}, "orders must hold each order read once"),
        ({"orders": ["CODE_FIRST", "CODE_FIRST"]}, "orders must hold each order read once"),
        ({"orders": ["NOT_READ"]}, "orders must hold each order read once"),
        ({"order": None}, "order does not follow"),
        ({"order": "DIFFERS"}, "order does not follow"),
        ({"order": "NOT_READ"}, "order does not follow"),
        ({"orders": []}, "order does not follow"),
        ({"orders": ["KEY_FIRST"]}, "order does not follow"),
        ({"label": "ecrecover_only"}, "order does not follow"),
        ({"label": "ecrecover_first_then_1271"}, "order does not follow"),
    ],
)
def test_row_that_does_not_fit_together_is_refused(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ComparisonRow.model_validate(ROW | change)


@pytest.mark.parametrize(
    "address",
    [
        "",
        "0x",
        "0x" + "A" * 40,
        "0X" + "a" * 40,
        "0x" + "a" * 39,
        "0x" + "a" * 41,
        "0x" + "g" * 40,
        " 0x" + "a" * 40,
        "0x" + "a" * 40 + "\n",
        "0x" + "a" * 40 + '"><script>',
    ],
)
def test_row_refuses_what_is_not_a_lowercase_address(address: str) -> None:
    # On the row alone, so that no rule of the whole file can refuse it first.
    with pytest.raises(ValidationError, match="String should match pattern"):
        ComparisonRow.model_validate(ROW | {"address": address})


@pytest.mark.parametrize("address", [None, 5, ["0x" + "a" * 40]])
def test_row_refuses_an_address_that_is_not_text(address: Any) -> None:
    with pytest.raises(ValidationError, match="address"):
        ComparisonRow.model_validate(ROW | {"address": address})


@pytest.mark.parametrize(
    "change",
    [{"name": "Token"}, {"behind_proxy": True}, {"orders": ["KEY_FIRST"]}],
)
def test_row_that_was_not_scanned_has_no_name_and_no_orders(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="has no name and no orders"):
        ComparisonRow.model_validate(UNSCANNED_ROW | change)


@pytest.mark.parametrize(
    ("change", "order"),
    [
        ({}, OrderOutcome.AGREES),
        ({"orders": ["CODE_FIRST", "KEY_FIRST"]}, OrderOutcome.AGREES),
        ({"orders": ["KEY_FIRST"], "order": "DIFFERS"}, OrderOutcome.DIFFERS),
        ({"orders": [], "order": "NOT_READ"}, OrderOutcome.NOT_READ),
        (
            {"verdict": "UNDETERMINED", "outcome": "NOT_SETTLED", "order": "NOT_SETTLED"},
            OrderOutcome.NOT_SETTLED,
        ),
        ({"label": "signer_selects_scheme", "order": None}, None),
        ({"label": "ecrecover_first_then_1271", "order": "DIFFERS"}, OrderOutcome.DIFFERS),
        (
            {"verdict": "KEY_ONLY_PATH", "key_only": "SOME_CHECKS"},
            OrderOutcome.AGREES,
        ),
    ],
)
def test_row_takes_each_order_outcome_the_rule_gives(
    change: dict[str, Any], order: OrderOutcome | None
) -> None:
    row = ComparisonRow.model_validate(ROW | change)
    assert row.order is order
    assert set(THEIR_ORDER) == {EcdsaOrder.ECRECOVER_FIRST_THEN_1271, EcdsaOrder.CODE_CHECK_FIRST}


def test_every_published_row_has_the_order_the_rule_gives(scans: list[list[Row]]) -> None:
    """The row's own check of ``order`` is the rule of ``evals.curated_check``, for every scan."""
    for rows in scans:
        for row in rows:
            shown = ComparisonRow(
                address=row.record.address,
                protocol="P",
                label=row.label.ecdsa_order,
                confidence=row.label.confidence,
                name="",
                behind_proxy=False,
                status=row.record.status,
                verdict=row.record.verdict,
                key_only=row.record.scope,
                outcome=row.outcome,
                order=row.order,
                orders=sorted(row.record.orders),
                seen_before=False,
            )
            assert shown.order is row.order


def _swapped_rows(payload: dict[str, Any]) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    copy["rows"][0], copy["rows"][-1] = copy["rows"][-1], copy["rows"][0]
    return copy


def _reversed(payload: dict[str, Any], key: str) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    copy[key].reverse()
    return copy


def _two_rows_of_one_address(payload: dict[str, Any]) -> dict[str, Any]:
    return _changed(payload, ["rows", 1, "address"], payload["rows"][0]["address"])


def _rows_out_of_address_order(payload: dict[str, Any]) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(payload))
    copy["rows"][0], copy["rows"][1] = copy["rows"][1], copy["rows"][0]
    return copy


BROKEN_FILES = {
    "scans out of order": (
        lambda p: _reversed(p, "scans"),
        "scans must be numbered from 1, in order",
    ),
    "scan numbered twice": (
        lambda p: _changed(p, ["scans", 1, "scan"], 1),
        "scans must be numbered from 1, in order",
    ),
    "scan of fewer addresses": (
        lambda p: _moved(p, ["scans", 0], {"rows": -1, "not_scanned": -1}),
        "every scan must hold the open half",
    ),
    "labels out of order": (
        lambda p: _reversed(p, "by_label"),
        "by_label must hold each of their labels once, in order",
    ),
    "label left out": (
        lambda p: _changed(p, ["by_label"], p["by_label"][:-1]),
        "by_label must hold each of their labels once, in order",
    ),
    "confidences out of order": (
        lambda p: _reversed(p, "by_confidence"),
        "by_confidence must hold each confidence once, in order",
    ),
    "address with two rows": (_two_rows_of_one_address, "an address has two rows"),
    "rows out of outcome order": (_swapped_rows, "rows must be in order of outcome"),
    "rows out of address order": (_rows_out_of_address_order, "rows must be in order of outcome"),
    "current scan miscounted": (
        lambda p: _moved(p, ["scans", -1], {"agrees": 1, "differs": -1}),
        "the current scan's counts are not those of the rows",
    ),
    "current scan with fewer unsettled": (
        lambda p: _moved(p, ["scans", -1], {"not_settled": -1, "not_scanned": 1}),
        "the current scan's counts are not those of the rows",
    ),
    "seen before miscounted": (
        lambda p: _moved(p, ["split"], {"seen_before": -1}),
        "seen_before is not the count of the rows seen before",
    ),
    "unseen miscounted": (
        lambda p: _moved(p, ["unseen"], {"agrees": 1, "differs": -1}),
        "unseen is not the count of the rows not seen before",
    ),
    "first unseen of other rows": (
        lambda p: _moved(p, ["first_unseen"], {"rows": -1, "not_scanned": -1}),
        "first_unseen must count the rows that unseen counts",
    ),
    "label miscounted": (
        lambda p: _moved(p, ["by_label", 0], {"agrees": -1, "strictly": -1, "differs": 1}),
        "by_label does not count the rows of each label",
    ),
    "confidence miscounted": (
        lambda p: _moved(p, ["by_confidence", 0], {"agrees": -1, "strictly": -1, "differs": 1}),
        "by_confidence does not count the rows of each confidence",
    ),
    "order miscounted": (
        lambda p: _moved(p, ["order"], {"agrees": -1, "strictly": -1, "differs": 1}),
        "order is not the count of the rows whose label names an order",
    ),
    "order strictly miscounted": (
        lambda p: _moved(p, ["order"], {"strictly": -1}),
        "order is not the count of the rows whose label names an order",
    ),
    "order unseen miscounted": (
        lambda p: _moved(p, ["order_unseen"], {"not_read": -1, "not_settled": 1}),
        "order_unseen is not the count of the rows not seen before",
    ),
}


@pytest.mark.parametrize("case", sorted(BROKEN_FILES))
def test_file_that_breaks_a_rule_is_refused(payload: dict[str, Any], case: str) -> None:
    change, message = BROKEN_FILES[case]
    assert WebsiteComparison.model_validate(payload)
    with pytest.raises(ValidationError, match=message):
        WebsiteComparison.model_validate(change(payload))


def test_strict_agreement_of_a_scan_is_kept_as_stated(payload: dict[str, Any]) -> None:
    """A row of the page does not say whether it agrees strictly, so the file is not held to it."""
    fewer = _moved(payload, ["scans", -1], {"strictly": -1})
    assert WebsiteComparison.model_validate(fewer).scans[-1].strictly == 133


# --- Writing and reading the file -----------------------------------------------------------------


def test_file_is_written_where_asked_and_read_back(
    published: WebsiteComparison, tmp_path: Path
) -> None:
    path = tmp_path / "deep" / "comparison.json"
    write_website_comparison(published, path)
    assert path.read_text(encoding="utf-8") == DEFAULT_OUTPUT.read_text(encoding="utf-8")
    assert load_website_comparison(path) == published


def test_missing_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(WebsiteComparisonError, match="website comparison not found"):
        load_website_comparison(tmp_path / "none.json")


@pytest.mark.parametrize("text", ["", "{}", "[]", '{"source": 1}', "not json"])
def test_file_that_is_not_a_comparison_is_reported(tmp_path: Path, text: str) -> None:
    path = tmp_path / "comparison.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(WebsiteComparisonError, match="invalid website comparison"):
        load_website_comparison(path)


def test_command_writes_the_file_and_says_what_it_holds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "comparison.json"
    assert main(["--output", str(path)]) == 0
    assert path.read_text(encoding="utf-8") == DEFAULT_OUTPUT.read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert f"Wrote {path}" in out
    assert "221 open addresses, 212 held" in out
    assert "first scan: 138 of 146 settled verdicts agree" in out
    assert "scan 4: 139 of 142 agree, 3 differ" in out
    assert "order of the two checks: 9 of 9 read agree" in out


def test_default_output_is_the_site_data_directory() -> None:
    assert DEFAULT_OUTPUT == WEBSITE / "data" / "comparison.json"
    assert DEFAULT_OUTPUT.is_file()


def test_builder_imports_no_model_client_and_nothing_from_the_llm_package() -> None:
    source = (REPO_ROOT / "evals" / "website_comparison.py").read_text(encoding="utf-8")
    for forbidden in ("openai", "anthropic", "from llm", "import llm", "httpx", "requests"):
        assert forbidden not in source


def test_readme_says_where_the_page_is_and_how_to_rebuild_its_data() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "https://skwaters.github.io/solidity-pqc-auditor/comparison.html" in readme
    assert "python evals/website_comparison.py" in readme
    assert "`website/data/comparison.json`" in readme
    assert "(evals/curated/README.md)" in readme


# --- The page -------------------------------------------------------------------------------------


def _page() -> str:
    return (WEBSITE / "comparison.html").read_text(encoding="utf-8")


def _flat_page() -> str:
    return " ".join(_page().split())


def _script() -> str:
    return (WEBSITE / "comparison.js").read_text(encoding="utf-8")


def _named_function(text: str, name: str) -> str:
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start)]


def _object_keys(text: str, name: str) -> list[str]:
    """The keys of the object literal assigned to the constant ``name``."""
    start = text.index(f"const {name} = {{")
    body = text[start : text.index("\n};\n", start)]
    return re.findall(r"^  ([A-Za-z_]+):", body, re.MULTILINE)


def test_page_loads_its_script_after_the_shared_one() -> None:
    page = _page()
    scripts = re.findall(r'<script src="([^"]+)"></script>', page)
    assert scripts == ["site.js", "comparison.js"]
    assert page.index("</main>") < page.index('<script src="site.js">')


def test_page_has_the_places_the_script_fills() -> None:
    page = _page()
    for element_id in (
        "comparison-status",
        "comparison-differences",
        "comparison-table",
        "comparison-rows",
    ):
        assert page.count(f'id="{element_id}"') == 1
        assert f'"#{element_id}"' in _script()
    assert (
        '<table class="survey-table compare-table" id="comparison-table" role="table" hidden>'
        in page
    )
    assert 'id="comparison-status" role="status"' in page


FIGURE_SOURCES = {
    "seed": 'Number.isInteger(split.seed) && split.seed >= 0 ? String(split.seed) : "–"',
    "open": "count(split.open)",
    "held": "count(split.held)",
    "seen-before": "count(split.seen_before)",
    "first-agreed": "count(first.agrees)",
    "first-settled": "count(first.settled)",
    "first-differed": "count(first.differs)",
    "first-not-settled": "count(first.not_settled)",
    "not-scanned": "count(first.not_scanned)",
    "first-unseen": "outOf(firstUnseen.agrees, firstUnseen.settled)",
    "scan-1": 'scanText(byKey(scans, "scan", 1))',
    "scan-2": 'scanText(byKey(scans, "scan", 2))',
    "scan-3": 'scanText(byKey(scans, "scan", 3))',
    "scan-4": 'scanText(byKey(scans, "scan", 4))',
    "order-rows": "count(order.rows)",
    "order-read": "count(order.read)",
    "order-agreed": "count(order.agrees)",
    "order-not-read": "count(order.not_read)",
    "order-not-settled": "count(order.not_settled)",
    "order-not-scanned": "count(order.not_scanned)",
    "order-unseen": "outOf(orderUnseen.agrees, orderUnseen.read)",
    "low-rows": "count(low.rows)",
    "low-settled": "count(low.settled)",
    "low-agreed": "count(low.agrees)",
}
"""What the script reads for each figure on the page. No browser runs in the unit tests."""


def test_every_figure_on_the_page_is_one_the_script_gives() -> None:
    wanted = set(re.findall(r'data-fill="([a-z0-9-]+)"', _page()))
    body = _named_function(_script(), "figures")
    given = set(re.findall(r'^    "?([a-z][a-z0-9-]*)"?:', body, re.MULTILINE))
    assert wanted == given == {*FIGURE_SOURCES, "commit"}
    # A figure the script has no value for is shown as a dash, not as "undefined".
    fill = _named_function(_script(), "fill")
    assert 'target.textContent = Object.hasOwn(values, key) ? values[key] : "–";' in fill


def test_each_figure_is_read_from_its_own_field(published: WebsiteComparison) -> None:
    body = _named_function(_script(), "figures")
    for figure, source in FIGURE_SOURCES.items():
        name = figure if re.fullmatch(r"[a-z]+", figure) else f'"{figure}"'
        assert f"    {name}: {source},\n" in body, figure
    assert "const split = comparison.split || {};" in body
    assert 'const first = byKey(scans, "scan", 1);' in body
    assert "const firstUnseen = comparison.first_unseen || {};" in body
    assert "const order = comparison.order || {};" in body
    assert "const orderUnseen = comparison.order_unseen || {};" in body
    assert 'const low = byKey(comparison.by_confidence, "confidence", "low");' in body
    assert "source.commit.slice(0, 12)" in body
    assert "COMMIT.test(source.commit)" in body
    # Every field the script reads is one the file has.
    stored = json.loads(published.model_dump_json())
    for field in re.findall(r"\b(?:split|first|firstUnseen|low)\.([a-z_]+)", body):
        assert field in {*stored["split"], *stored["scans"][0]}, field
    for field in re.findall(r"\b(?:order|orderUnseen)\.([a-z_]+)", body):
        assert field in stored["order"], field
    scan = _named_function(_script(), "scanText")
    for field in re.findall(r"scan\.([a-z_]+)", scan):
        assert field in stored["scans"][0], field
    assert "if (!scan || !Number.isInteger(scan.settled)) return" in scan


def test_page_has_a_line_for_each_scan_in_the_file(published: WebsiteComparison) -> None:
    page = _page()
    lines = re.findall(r'<li><strong>(\w+) scan\.</strong> <span data-fill="scan-(\d)">', page)
    assert lines == [("First", "1"), ("Second", "2"), ("Third", "3"), ("Fourth", "4")]
    assert len(lines) == len(published.scans) == len(SCAN_PATHS)


def test_every_figure_starts_as_a_dash_and_not_as_a_number() -> None:
    inner = re.findall(r"data-fill=\"[a-z0-9-]+\">([^<]*)<", _page())
    assert len(inner) >= 25
    assert set(inner) == {"–"}


def test_script_has_a_label_for_every_value_the_file_can_hold() -> None:
    script = _script()
    assert _object_keys(script, "VERDICT_LABELS") == [verdict.value for verdict in Verdict]
    assert _object_keys(script, "KEY_ONLY_LABELS") == [scope.value for scope in KeyOnlyScope]
    assert sorted(_object_keys(script, "OUTCOME_LABELS")) == sorted(
        outcome.value for outcome in Outcome
    )
    assert sorted(_object_keys(script, "ORDER_LABELS")) == sorted(
        order.value for order in THEIR_ORDER.values()
    )
    assert _object_keys(script, "CONFIDENCE_LABELS") == [c.value for c in Confidence]
    assert sorted(_object_keys(script, "STATUS_LABELS")) == sorted(
        status.value for status in Status if status != Status.SCANNED
    )
    listed = script[script.index("const THEIR_LABELS = [") :]
    listed = listed[: listed.index("];")]
    assert re.findall(r'^  "([^"]+)",$', listed, re.MULTILINE) == [o.value for o in EcdsaOrder]
    for outcome in ("DIFFERS", "NOT_READ", "AGREES"):
        assert f'row.order === "{outcome}"' in script
        assert outcome in {kind.value for kind in OrderOutcome}


def test_script_shows_an_unknown_value_as_text_not_as_a_property() -> None:
    script = _script()
    label = _named_function(script, "labelFor")
    assert 'if (typeof value !== "string") return "";' in label
    assert "Object.hasOwn(labels, value) ? labels[value] : value" in label
    verdict = _named_function(script, "verdictCell")
    guard = 'typeof row.verdict === "string" && Object.hasOwn(VERDICT_LABELS, row.verdict)'
    assert verdict.index(guard) < verdict.index("tag.dataset.verdict = row.verdict;")
    scope = "Object.hasOwn(KEY_ONLY_LABELS, row.key_only)"
    assert verdict.index(scope) < verdict.index("scope.dataset.scope = row.key_only;")
    rows = _named_function(script, "showRows")
    outcome = 'typeof row.outcome === "string" && Object.hasOwn(OUTCOME_LABELS, row.outcome)'
    assert rows.index(outcome) < rows.index("line.dataset.outcome = row.outcome;")
    theirs = _named_function(script, "theirLabel")
    assert 'typeof value === "string" && THEIR_LABELS.includes(value) ? value : ""' in theirs
    orders = _named_function(script, "orderNote")
    assert 'typeof order === "string" && Object.hasOwn(ORDER_LABELS, order)' in orders


def test_script_passes_over_a_row_that_is_not_an_object() -> None:
    script = _script()
    rows = _named_function(script, "rowsOf")
    assert "Array.isArray(comparison.rows) ? comparison.rows : []" in rows
    assert 'rows.filter((row) => row !== null && typeof row === "object")' in rows
    # The list is read in that function and nowhere else.
    assert script.count("= rowsOf(comparison)") == 2
    assert script.count("comparison.rows") == 2


def test_script_reads_counts_as_numbers() -> None:
    count = _named_function(_script(), "count")
    assert "Number.isInteger(value) && value >= 0" in count
    assert '"–"' in count


def test_script_reads_only_the_comparison_data_file() -> None:
    script = _script()
    assert re.findall(r"const [A-Z_]+_URL = \"([^\"]+)\";", script) == [
        "data/comparison.json",
        "https://etherscan.io/address/",
    ]
    assert re.findall(r"fetch\(([^)]*)\)", script) == ["COMPARISON_URL"]
    assert (WEBSITE / "data" / "comparison.json").is_file()


def test_script_names_no_host_but_the_explorer() -> None:
    script = _script()
    assert re.findall(r"https?:(?://)([A-Za-z0-9.\-]+)", script) == ["etherscan.io"]
    assert "http:" not in script


def test_script_sets_a_link_only_for_a_checked_address() -> None:
    script = _script()
    assert "const ADDRESS = /^0x[0-9a-f]{40}$/;" in script
    builder = _named_function(script, "addressNode")
    check = builder.index('if (typeof address !== "string" || !ADDRESS.test(address)) {')
    assert check < builder.index("link.href = `${EXPLORER_ADDRESS_URL}${address}`;")
    assert 'link.target = "_blank";' in builder
    assert 'link.rel = "noopener noreferrer";' in builder
    assert "link.textContent = address;" in builder
    # A value that is not text is never turned into text: an object can make that throw.
    assert 'plain.textContent = typeof address === "string" ? address : "";' in builder
    assert "String(address)" not in script
    assert script.count(".href") == 1
    assert 'setAttribute("href"' not in script
    assert "location" not in script
    assert "window.open" not in script


def test_script_writes_every_value_as_text() -> None:
    script = _script()
    assert "textContent" in script
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script
    # The only attributes given a value from the data are checked against the known values.
    assert re.findall(r"setAttribute\(\"([a-z-]+)\"", script) == ["role", "role"]
    assert script.count(".dataset.verdict = ") == 1
    assert script.count(".dataset.scope = ") == 1
    assert script.count(".dataset.outcome = ") == 1
    assert script.count('.dataset.differs = "true"') == 1
    assert script.count(".className = ") == len(re.findall(r'\.className = "[a-z ]+";', script)) + 1
    assert "if (className) td.className = className;" in script


def test_page_reports_a_comparison_it_cannot_load() -> None:
    show = _named_function(_script(), "showComparison")
    assert "catch (_error)" in show
    assert "The stored comparison could not be loaded." in show
    assert "status.hidden = false;" in show
    assert 'if (!comparison || typeof comparison !== "object") throw' in show


def test_page_without_scripts_shows_its_text_and_a_link_to_the_data() -> None:
    page = _flat_page()
    noscript = page[page.index("<noscript>") : page.index("</noscript>")]
    assert '<a href="data/comparison.json">the comparison data file</a>' in noscript
    assert "blob/main/evals/curated/README.md" in noscript
    assert NOTES.is_file()
    assert "A rule that was fixed before any of these addresses was scanned" in page


def test_table_keeps_its_meaning_when_a_narrow_screen_lays_it_out_as_blocks() -> None:
    page = _page()
    table = page[page.index("<table") : page.index("</table>")]
    assert table.count('role="columnheader"') == 3
    assert re.findall(r'<th scope="col" role="columnheader">([^<]+)</th>', table) == [
        "Contract",
        "Their label",
        "Verdict",
    ]
    assert '<thead role="rowgroup">' in table and 'role="rowgroup"></tbody>' in table
    script = _script()
    assert 'line.setAttribute("role", "row");' in script
    assert 'td.setAttribute("role", "cell");' in script
    assert "line.append(contractCell(row), theirCell(row), verdictCell(row));" in script
    # With the header out of sight, the cell itself says whose label it holds.
    assert '"Their label" : `Their label, ${confidence}`' in script
    styles = (WEBSITE / "styles.css").read_text(encoding="utf-8")
    narrow = styles[styles.index("/* The Comparison page's table has no rank") :]
    narrow = narrow[: narrow.index("/* On a narrow screen the table keeps the line")]
    assert "@media (max-width: 700px)" in narrow
    assert "grid-template-columns: minmax(0, 1fr);" in narrow
    assert ".compare-table .theirs,\n  .compare-table .outcome {\n    grid-column: 1;" in narrow


# --- What the page says in words ------------------------------------------------------------------


def test_what_the_page_says_in_words_holds_for_the_file(published: WebsiteComparison) -> None:
    page = _flat_page()
    notes = " ".join(NOTES.read_text(encoding="utf-8").split())
    assert f"Another project labelled {published.source.labels} Ethereum contracts" in page
    assert f"It classified {published.source.labels} of them by hand" in page
    assert published.split.held_scanned is False
    assert "Not scanned yet." in page
    assert "addresses have not been scanned" in page
    assert "Half of their list is compared here." in page
    assert abs(published.split.open - published.split.held) < 10
    # The eight differences of the first scan, as the notes settle them.
    assert published.scans[0].differs == 8
    assert "Seven were the scanner's error, and one is a difference in the question." in page
    assert (
        "Seven of the eight are the scanner's error and one is a difference in the question."
        in notes
    )
    assert "This is the measurement." in page
    assert "The first scan is the measurement." in notes
    assert "The later figures are not blind" in page
    # One agreement fewer than the scan before, and why.
    third, fourth = published.scans[2], published.scans[3]
    assert fourth.agrees == third.agrees - 1
    assert "The fourth scan agrees at one address fewer than the third, and that was a choice" in (
        page
    )
    assert fourth.differs - third.differs + 1 == 2
    assert "Reading it again brought back two differences" in page
    # The order.
    assert published.order.not_read == 1
    assert "Both checks are on one line there" in page
    assert "This is not a blind figure either." in page
    assert "They are not recall or precision." in page


def test_page_explains_each_difference_it_lists(published: WebsiteComparison) -> None:
    page = _flat_page()
    differing = [row for row in published.rows if row.outcome == Outcome.DIFFERS]
    assert sorted((row.name, row.label.value, row.verdict.value) for row in differing) == [
        ("EtherDelta", "signer_selects_scheme", "KEY_ONLY_PATH"),
        ("VRFCoordinatorV2", "n/a", "KEY_ONLY_PATH"),
        ("VRFCoordinatorV2_5", "n/a", "KEY_ONLY_PATH"),
    ]
    assert all(row.key_only == KeyOnlyScope.EVERY_CHECK for row in differing)
    assert "At EtherDelta every signature check is key-only, as the verdict says." in page
    assert "The two Chainlink VRF coordinators verify a proof of randomness" in page
    assert "No account's signature is checked, as their label says." in page
    show = _named_function(_script(), "showDifferences")
    assert '.filter((row) => row.outcome === "DIFFERS")' in show
    assert 'none.textContent = "Nowhere.";' in show


def test_page_states_the_rule_the_comparison_uses() -> None:
    page = _flat_page()
    assert "Their label <code>ecrecover_only</code> agrees with a key-only path." in page
    for label in EcdsaOrder:
        assert f"<code>{label.value}</code>" in page
    assert "An undetermined verdict is counted as not settled" in page
    assert "It never counts as agreeing." in page


def test_page_credits_their_work_and_links_to_it(published: WebsiteComparison) -> None:
    page = _page()
    links = re.findall(r'href="(https://[^"]+)"', page[page.index("<main") : page.index("</main>")])
    assert set(links) == {
        published.source.repository,
        "https://ethereum.github.io/pq-chain-analysis/",
        "https://github.com/skwaters/solidity-pqc-auditor/blob/main/evals/curated/README.md",
    }
    assert published.source.licence == "CC0-1.0"
    flat = _flat_page()
    assert "published under CC0 1.0" in flat
    assert 'read at commit <code data-fill="commit">–</code>' in flat
    assert "It does not speak for them, and they have not reviewed it." in flat
    assert "This page uses their address, their name for the protocol and their label" in flat


def test_page_is_in_the_header_and_footer_of_every_page() -> None:
    for path in sorted(WEBSITE.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        assert text.count('href="comparison.html"') == 2, path.name
        here = '<a href="comparison.html" aria-current="page">Comparison</a>'
        assert (here in text) is (path.name == "comparison.html")
        assert '<li><a href="comparison.html">Comparison</a></li>' in text
