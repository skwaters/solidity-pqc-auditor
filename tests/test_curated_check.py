"""The comparison with labels another project wrote by reading contracts (#171).

No test makes a network call: the scan of the open half is committed, and the tests
of the scan itself replace the function that asks Sourcify.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from evals import curated_check
from evals.curated_check import (
    ALTERNATIVE,
    COLUMNS,
    FIRST_OPEN_RESULTS_PATH,
    HELD_RESULTS_PATH,
    LABELS_PATH,
    MAX_NAME_CHARS,
    OPEN_RESULTS_PATH,
    ROUNDS,
    SECOND_OPEN_RESULTS_PATH,
    SEED,
    SPLIT_PATH,
    THEIR_LICENCE,
    THEIR_ORDER,
    THEIR_PATH,
    THEIR_REPOSITORY,
    THIRD_OPEN_RESULTS_PATH,
    Confidence,
    CuratedError,
    CuratedRecord,
    CuratedRun,
    EcdsaOrder,
    Half,
    OrderOutcome,
    Outcome,
    Reliance,
    Row,
    Split,
    TheirLabel,
    TheirLabels,
    agrees_strictly,
    compare,
    draw_split,
    format_comparison,
    format_orders,
    import_labels,
    load_labels,
    load_run,
    load_split,
    main,
    order_agrees_strictly,
    order_outcome,
    order_tally,
    outcome,
    plain_name,
    read_their_csv,
    results_path,
    scan_addresses,
    tally,
    unseen,
)
from evals.survey_check import RESULTS_PATH as SURVEY_RESULTS_PATH
from pydantic import ValidationError

from deployed.selection import SelectionEntry
from deployed.sourcify import RequestFailedError
from deployed.survey import (
    KeyOnlyScope,
    Status,
    Survey,
    SurveyedContract,
    SurveyRecord,
    Verdict,
    verdict_of,
)
from schemas.audit_schema import SignerOrder

A = "0x" + "a" * 40
B = "0x" + "b" * 40
C = "0x" + "c" * 40
D = "0x" + "d" * 40
SHA = "5" * 64
COMMIT = "7" * 40

THEIR_COMMIT = "7fb177d92efe11c4d5e099964ea1b806d797292d"
THEIR_SHA256 = "05bc3f2f7e09b115a8e2155c4e2fb6d1b345fdb3f9010c87dea11816f2fad77c"


def _label(**overrides: Any) -> TheirLabel:
    fields: dict[str, Any] = {
        "address": A,
        "protocol": "Some Protocol",
        "contract_name": "Router",
        "is_account": False,
        "function": "user_auth_permit",
        "reliance": "sole",
        "ecdsa_order": "ecrecover_only",
        "confidence": "high",
    }
    return TheirLabel.model_validate(fields | overrides)


def _labels(*labels: TheirLabel, sha256: str = SHA) -> TheirLabels:
    return TheirLabels(
        repository=THEIR_REPOSITORY,
        commit=COMMIT,
        path=THEIR_PATH,
        sha256=sha256,
        licence=THEIR_LICENCE,
        labels=sorted(labels, key=lambda label: label.address),
    )


def _contract(*answers: str, address: str = A) -> SurveyedContract:
    return SurveyedContract.model_validate(
        {
            "address": address,
            "role": "contract",
            "name": "Token",
            "match": "exact_match",
            "sources_published": 1,
            "sources_scanned": 1,
            "sources_digest": "0" * 64,
            "entry_points_found": True,
            "sinks": [
                {"source": "T.sol", "line": line, "pattern": "ecrecover", "signer_support": answer}
                for line, answer in enumerate(answers, start=1)
            ],
        }
    )


def _record(*answers: str, address: str = A) -> CuratedRecord:
    contracts = [_contract(*answers, address=address)]
    return CuratedRecord(
        address=address,
        status=Status.SCANNED,
        verdict=verdict_of(contracts, []),
        contracts=contracts,
    )


def _not_scanned(address: str = A, status: Status = Status.NOT_VERIFIED) -> CuratedRecord:
    return CuratedRecord(address=address, status=status, verdict=Verdict.NOT_SCANNED)


def _csv(*rows: dict[str, str], header: tuple[str, ...] | None = None) -> bytes:
    columns = header or (*COLUMNS, "evidence")
    base = {
        "address": A,
        "protocol": "Some Protocol",
        "contract_name": "Router",
        "is_account": "False",
        "function": "user_auth_permit",
        "reliance": "sole",
        "ecdsa_order": "ecrecover_only",
        "confidence": "high",
        "evidence": "read at source",
    }
    lines = [",".join(columns)]
    for row in rows:
        cells = base | row
        lines.append(",".join('"' + cells[c].replace('"', '""') + '"' for c in columns))
    return ("\n".join(lines) + "\n").encode()


# --- The files that are kept ----------------------------------------------------------------------


@pytest.fixture(scope="module")
def labels() -> TheirLabels:
    return load_labels()


@pytest.fixture(scope="module")
def split() -> Split:
    return load_split()


@pytest.fixture(scope="module")
def survey_addresses() -> set[str]:
    survey = Survey.model_validate_json(SURVEY_RESULTS_PATH.read_bytes())
    return {record.address for record in survey.records}


def test_labels_say_where_they_were_read_from(labels: TheirLabels) -> None:
    assert labels.repository == THEIR_REPOSITORY == "https://github.com/ethereum/pq-chain-analysis"
    assert labels.path == THEIR_PATH
    assert labels.commit == THEIR_COMMIT
    assert labels.sha256 == THEIR_SHA256
    assert labels.licence == THEIR_LICENCE == "CC0-1.0"


def test_labels_are_the_ones_counted_before_the_split(labels: TheirLabels) -> None:
    assert len(labels.labels) == 433
    assert Counter(label.ecdsa_order for label in labels.labels) == {
        EcdsaOrder.ECRECOVER_ONLY: 195,
        EcdsaOrder.NOT_APPLICABLE: 154,
        EcdsaOrder.SIGNER_SELECTS_SCHEME: 62,
        EcdsaOrder.ECRECOVER_FIRST_THEN_1271: 12,
        EcdsaOrder.CODE_CHECK_FIRST: 10,
    }
    assert Counter(label.confidence for label in labels.labels) == {
        Confidence.HIGH: 287,
        Confidence.MEDIUM: 81,
        Confidence.LOW: 65,
    }
    assert sum(label.is_account for label in labels.labels) == 87


def test_kept_labels_round_trip(labels: TheirLabels) -> None:
    assert TheirLabels.model_validate_json(labels.model_dump_json()) == labels
    assert LABELS_PATH.read_text(encoding="utf-8") == labels.model_dump_json(indent=2) + "\n"


def test_kept_labels_hold_none_of_their_free_text_but_names(labels: TheirLabels) -> None:
    stored = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    assert {key for label in stored["labels"] for key in label} == set(COLUMNS)
    assert "evidence" not in COLUMNS and "pq_replacement" not in COLUMNS


def test_split_is_the_one_the_seed_draws(labels: TheirLabels, split: Split) -> None:
    assert split.seed == SEED == 171
    assert split == draw_split(labels, split.seen_before, SEED)
    assert split.labels_sha256 == labels.sha256
    assert SPLIT_PATH.read_text(encoding="utf-8") == split.model_dump_json(indent=2) + "\n"


def test_halves_cover_their_list_and_do_not_meet(labels: TheirLabels, split: Split) -> None:
    assert (len(split.open), len(split.held)) == (221, 212)
    assert not set(split.open) & set(split.held)
    assert set(split.open) | set(split.held) == {label.address for label in labels.labels}


def test_addresses_already_compared_are_open_and_named(
    labels: TheirLabels, split: Split, survey_addresses: set[str]
) -> None:
    theirs = {label.address for label in labels.labels}
    assert set(split.seen_before) == survey_addresses & theirs
    assert len(split.seen_before) == 8
    assert set(split.seen_before) <= set(split.open)
    assert not set(split.held) & survey_addresses


def test_each_label_is_halved(labels: TheirLabels, split: Split) -> None:
    held, seen = set(split.held), set(split.seen_before)
    for order in EcdsaOrder:
        group = [label.address for label in labels.labels if label.ecdsa_order == order]
        unseen = [address for address in group if address not in seen]
        assert sum(address in held for address in group) == len(unseen) // 2


def test_each_half_has_its_result_in_the_repository() -> None:
    assert results_path(Half.HELD) == HELD_RESULTS_PATH
    assert results_path(Half.OPEN).name == "open_results.json"
    assert sorted(path.name for path in LABELS_PATH.parent.iterdir()) == [
        "README.md",
        "first_scan",
        "held_results.json",
        "open_results.json",
        "second_scan",
        "split.json",
        "their_labels.json",
        "third_scan",
    ]


# --- The four scans of the open half, as committed ------------------------------------------------

FIRST_SCAN_SHA256 = "f7e8c5096fa0f035e85a6e744e7c73bee479a9928c7f171945f132cecb88225d"
"""The first scan is the measurement. It is kept as it was written (#171)."""

FORWARDERS = {
    "0x0000000000bbf5c5fd284e657f01bd000933c96d": "Adapter",
    "0x0632dcc37b1fabf2cad20538a5390d23c830962e": "Proxy",
    "0x4aa42145aa6ebf72e164c9bbc74fbd3788045016": "EternalStorageProxy",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff": "ZeroEx",
}
"""The four contracts that forward their calls and were first said to check no signature (#173)."""

KEEPER = "0x6593c7de001fc8542bb1703532ee1e5aa0d458fd"

SECOND_SCAN_SHA256 = "470d5180f5ee8b78443d4252182fa00b6cec4b4748aa1705aeda2495bc7f594d"
"""The second scan is kept as it was written (#173)."""

ZERO_EX_V2 = "0x080bf510fcbf18b91105470639e9561022937712"
VRF_V2 = "0x271682deb8c4e0901d1a1550ad2e64d568e69909"
VRF_V2_5 = "0xd7f86b4b8cae7d942340ff628f82735b7a20893a"
CHAINFLIP = "0xcd351d3626dc244730796a3168d315168ebf08be"
ETHERDELTA = "0x8d12a197cb00d4747a1fe03395095ce2a5cc6819"
"""The addresses the third scan is about (#177, #179), and the difference it leaves."""

THIRD_SCAN_SHA256 = "8da2a2fe78a0d01fd5f617f8d05b9ea3683991b6d0dec8b5e9c3b356a0dcd5cb"
"""The third scan is kept as it was written (#181)."""

LIDO = "0xae7ab96520de3a18e5e111b5eaab095312d7fe84"
ANGSTROM = "0x0000000aa232009084bd71a5797d089aa4edfad4"
BEBOP = "0xbbbbbbb520d69a9775e85b458c58c648259fad5f"
"""Addresses the notes on the order of the two checks name (#189)."""

RUN_OTHER_CODE = {
    # A fallback function reaches a ``call`` and no ``delegatecall``.
    "0x00000047bb99ea4d791bb749d970de71ee0b1a34",
    # Both: the three Safe singletons.
    "0x34cfac646f301356faa8b21e94227e3583fe3f5f",
    "0x41675c099f32341bf84bfc5382af534df5c7461a",
    "0xd9db270c1b5e3bd161e8c8503c55ceabee709552",
    # A named function reaches a ``delegatecall``, and the fallback function does not.
    "0x080bf510fcbf18b91105470639e9561022937712",
    "0x111111125421ca6dc452d289314280a0f8842a65",
    "0x2b4045c4ad431cefeb93518ed2a87fecc03aeac3",
    "0x2f4a01b9de95889f8c6dadda579a3b7dddef600e",
    "0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0",
    "0x3f2e4e5a70f2a424d7c4e4e0323c878c77c20537",
    "0x5fa60726e62c50af45ff2f6280c468da438a7837",
    "0x9008d19f58aabd9ed0d60971565aa8510560ab41",
    "0x9cfa4daedbf2cdabdbff3776ddd741e48380e6f2",
    "0xa42c9f74ac8cb3d957ec1bd1c96b9ccecc1950aa",
    "0xa6ca0607190d03cf16fe6f2865cf40c3d160ccf3",
    "0xbeef01735c132ada46aa9aa4c54623caa92a64cb",
    "0xc4a1a1bae73ca6aceb2faa62ce08bfabcd2323b6",
    "0xc96ca8f090b7ef89c8ec43a50ac802a22935e99b",
    "0xe92b586627cca7a83dc919cc7127196d70f55a06",
    "0xf7a6d9d7df917c072ac8987a820c58aa27a0e798",
}
"""The 20 contracts that run other code in one of two ways the scanner does not count as
forwarding. They were found by reading sources that are not kept (#189), so the list is
stated here and not worked out."""


@pytest.fixture(scope="module")
def first_rows(labels: TheirLabels, split: Split) -> list[Row]:
    return compare(labels, split, load_run(FIRST_OPEN_RESULTS_PATH))


@pytest.fixture(scope="module")
def second_rows(labels: TheirLabels, split: Split) -> list[Row]:
    return compare(labels, split, load_run(SECOND_OPEN_RESULTS_PATH))


@pytest.fixture(scope="module")
def third_rows(labels: TheirLabels, split: Split) -> list[Row]:
    return compare(labels, split, load_run(THIRD_OPEN_RESULTS_PATH))


@pytest.fixture(scope="module")
def open_rows(labels: TheirLabels, split: Split) -> list[Row]:
    """The fourth scan, which is the one ``compare`` reads."""
    return compare(labels, split, load_run(OPEN_RESULTS_PATH))


def test_first_scan_is_kept_as_it_was_written(labels: TheirLabels, split: Split) -> None:
    assert FIRST_OPEN_RESULTS_PATH.parent.name == "first_scan"
    assert hashlib.sha256(FIRST_OPEN_RESULTS_PATH.read_bytes()).hexdigest() == FIRST_SCAN_SHA256
    run = load_run(FIRST_OPEN_RESULTS_PATH)
    assert run.half == Half.OPEN
    assert run.labels_sha256 == labels.sha256
    assert [record.address for record in run.records] == split.open
    assert CuratedRun.model_validate_json(run.model_dump_json()) == run
    # It was written before a contract was asked whether it forwards.
    assert b"forwards_calls" not in FIRST_OPEN_RESULTS_PATH.read_bytes()
    assert not any(item.forwards_calls for record in run.records for item in record.contracts)
    assert [path.name for path in FIRST_OPEN_RESULTS_PATH.parent.iterdir()] == ["open_results.json"]


def test_second_scan_is_kept_as_it_was_written(labels: TheirLabels, split: Split) -> None:
    assert SECOND_OPEN_RESULTS_PATH.parent.name == "second_scan"
    assert hashlib.sha256(SECOND_OPEN_RESULTS_PATH.read_bytes()).hexdigest() == SECOND_SCAN_SHA256
    run = load_run(SECOND_OPEN_RESULTS_PATH)
    assert run.half == Half.OPEN
    assert run.labels_sha256 == labels.sha256
    assert [record.address for record in run.records] == split.open
    assert CuratedRun.model_validate_json(run.model_dump_json()) == run
    assert [path.name for path in SECOND_OPEN_RESULTS_PATH.parent.iterdir()] == [
        "open_results.json"
    ]
    assert SECOND_OPEN_RESULTS_PATH.read_bytes() != OPEN_RESULTS_PATH.read_bytes()
    assert SECOND_OPEN_RESULTS_PATH.read_bytes() != FIRST_OPEN_RESULTS_PATH.read_bytes()


def test_third_scan_is_kept_as_it_was_written(labels: TheirLabels, split: Split) -> None:
    assert THIRD_OPEN_RESULTS_PATH.parent.name == "third_scan"
    assert hashlib.sha256(THIRD_OPEN_RESULTS_PATH.read_bytes()).hexdigest() == THIRD_SCAN_SHA256
    run = load_run(THIRD_OPEN_RESULTS_PATH)
    assert run.half == Half.OPEN
    assert run.labels_sha256 == labels.sha256
    assert [record.address for record in run.records] == split.open
    assert CuratedRun.model_validate_json(run.model_dump_json()) == run
    # It was written before a line said which of its two checks is tried first (#185).
    assert b'"order"' not in THIRD_OPEN_RESULTS_PATH.read_bytes()
    assert [path.name for path in THIRD_OPEN_RESULTS_PATH.parent.iterdir()] == ["open_results.json"]
    others = (OPEN_RESULTS_PATH, FIRST_OPEN_RESULTS_PATH, SECOND_OPEN_RESULTS_PATH)
    assert all(THIRD_OPEN_RESULTS_PATH.read_bytes() != path.read_bytes() for path in others)


def test_open_half_was_scanned_whole_and_for_these_labels(
    labels: TheirLabels, split: Split
) -> None:
    run = load_run(OPEN_RESULTS_PATH)
    assert run.half == Half.OPEN
    assert run.labels_sha256 == labels.sha256
    assert [record.address for record in run.records] == split.open
    stored = OPEN_RESULTS_PATH.read_text(encoding="utf-8")
    assert stored == run.model_dump_json(indent=2) + "\n"
    # The fourth scan is the first to hold the order of the two checks (#185).
    assert Counter(
        sink.order for record in run.records for found in record.contracts for sink in found.sinks
    ) == {SignerOrder.NOT_READ: 608, SignerOrder.KEY_FIRST: 22, SignerOrder.CODE_FIRST: 10}
    assert Counter(record.status for record in run.records) == {
        Status.SCANNED: 154,
        Status.NOT_VERIFIED: 66,
        Status.NOT_USABLE: 1,
    }


@pytest.mark.parametrize(
    "path",
    [OPEN_RESULTS_PATH, FIRST_OPEN_RESULTS_PATH, SECOND_OPEN_RESULTS_PATH, THIRD_OPEN_RESULTS_PATH],
)
def test_open_half_holds_no_address_of_the_held_half(split: Split, path: Path) -> None:
    run = load_run(path)
    held = set(split.held)
    for record in run.records:
        listed = [item.address for item in record.contracts]
        assert not held & set(listed)


def test_first_scan_agreement_is_what_the_notes_say(first_rows: list[Row], split: Split) -> None:
    counted = tally(first_rows)
    assert (counted.rows, counted.answered, counted.agrees, counted.strictly) == (
        221,
        146,
        138,
        134,
    )
    assert (counted.differs, counted.not_settled, counted.not_scanned) == (8, 8, 67)
    rest = tally(unseen(first_rows, split))
    assert (rest.rows, rest.answered, rest.agrees, rest.strictly) == (213, 139, 131, 127)
    assert (rest.differs, rest.not_settled, rest.not_scanned) == (8, 7, 67)


def test_second_scan_agreement_is_what_the_notes_say(second_rows: list[Row], split: Split) -> None:
    counted = tally(second_rows)
    assert (counted.rows, counted.answered, counted.agrees, counted.strictly) == (
        221,
        142,
        138,
        133,
    )
    assert (counted.differs, counted.not_settled, counted.not_scanned) == (4, 12, 67)
    rest = tally(unseen(second_rows, split))
    assert (rest.rows, rest.answered, rest.agrees, rest.strictly) == (213, 135, 131, 126)
    assert (rest.differs, rest.not_settled, rest.not_scanned) == (4, 11, 67)


def test_third_scan_agreement_is_what_the_notes_say(third_rows: list[Row], split: Split) -> None:
    counted = tally(third_rows)
    assert (counted.rows, counted.answered, counted.agrees, counted.strictly) == (
        221,
        142,
        140,
        135,
    )
    assert (counted.differs, counted.not_settled, counted.not_scanned) == (2, 12, 67)
    rest = tally(unseen(third_rows, split))
    assert (rest.rows, rest.answered, rest.agrees, rest.strictly) == (213, 135, 133, 128)
    assert (rest.differs, rest.not_settled, rest.not_scanned) == (2, 11, 67)
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    assert "for 140 of the 142 settled addresses, and for 135 strictly" in notes
    assert "compared before the split: 133 of 135, and 128 strictly" in notes
    assert "The third was made after two more causes were fixed, and is not a blind figure" in notes


def test_fourth_scan_agreement_is_what_the_notes_say(open_rows: list[Row], split: Split) -> None:
    counted = tally(open_rows)
    assert (counted.rows, counted.answered, counted.agrees, counted.strictly) == (
        221,
        142,
        139,
        134,
    )
    assert (counted.differs, counted.not_settled, counted.not_scanned) == (3, 12, 67)
    rest = tally(unseen(open_rows, split))
    assert (rest.rows, rest.answered, rest.agrees, rest.strictly) == (213, 135, 132, 127)
    assert (rest.differs, rest.not_settled, rest.not_scanned) == (3, 11, 67)
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    assert "for 139 of the 142 settled addresses, and for 134 strictly" in notes
    assert "compared before the split: 132 of 135, and 127 strictly" in notes
    assert "The open half has been scanned four times." in notes
    assert (
        "Nor is the fourth, made after one of those two fixes was narrowed and the order of the "
        "two checks was added." in notes
    )
    assert "in the fourth scan. No source is kept." in notes
    assert "| `third_scan/open_results.json` | The same for the third scan, kept as it" in notes


def _facts(record: CuratedRecord) -> list[tuple[object, ...]]:
    """Everything a scan found at an address but whether its contracts forward."""
    return [
        (item.address, item.role, item.name, item.sources_digest, item.entry_points_found)
        + tuple((sink.source, sink.line, sink.pattern, sink.signer_support) for sink in item.sinks)
        for item in record.contracts
    ] + [(item.address, item.status) for item in record.unscanned]


def test_second_scan_differs_from_the_first_only_where_a_contract_forwards(
    first_rows: list[Row], second_rows: list[Row]
) -> None:
    changed = {}
    for before, after in zip(first_rows, second_rows, strict=True):
        assert before.label == after.label
        assert before.record.status == after.record.status
        assert _facts(before.record) == _facts(after.record)
        was = (before.record.verdict, before.record.scope)
        now = (after.record.verdict, after.record.scope)
        if was != now:
            changed[after.label.address] = (was, now, before.outcome, after.outcome)
    assert set(changed) == set(FORWARDERS) | {KEEPER}
    for address in FORWARDERS:
        assert changed[address] == (
            (Verdict.NO_SIGNATURE_CHECK, None),
            (Verdict.UNDETERMINED, None),
            Outcome.DIFFERS,
            Outcome.NOT_SETTLED,
        )
    assert changed[KEEPER] == (
        (Verdict.KEY_ONLY_PATH, KeyOnlyScope.EVERY_CHECK),
        (Verdict.KEY_ONLY_PATH, KeyOnlyScope.SOME_CHECKS),
        Outcome.AGREES,
        Outcome.AGREES,
    )


def _sinks(record: CuratedRecord) -> list[tuple[str, int, str, str]]:
    return [
        (sink.source.rsplit("/", 1)[-1], sink.line, sink.pattern, sink.signer_support.value)
        for item in record.contracts
        for sink in item.sinks
    ]


def test_third_scan_differs_from_the_second_at_four_addresses_and_nowhere_else(
    second_rows: list[Row], third_rows: list[Row]
) -> None:
    changed = {}
    for before, after in zip(second_rows, third_rows, strict=True):
        assert before.label == after.label
        assert before.record.status == after.record.status
        # No source changed, no contract was added, and none stopped or started forwarding.
        assert [
            (item.address, item.role, item.name, item.sources_digest, item.forwards_calls)
            for item in before.record.contracts
        ] == [
            (item.address, item.role, item.name, item.sources_digest, item.forwards_calls)
            for item in after.record.contracts
        ]
        assert before.record.unscanned == after.record.unscanned
        if before.record != after.record:
            changed[after.label.address] = (
                (before.record.verdict, before.record.scope, before.outcome),
                (after.record.verdict, after.record.scope, after.outcome),
            )
    key_only = (Verdict.KEY_ONLY_PATH, KeyOnlyScope.EVERY_CHECK)
    assert changed == {
        ZERO_EX_V2: (
            (*key_only, Outcome.DIFFERS),
            (Verdict.CONTRACT_SIGNERS_ACCEPTED, None, Outcome.AGREES),
        ),
        VRF_V2: ((*key_only, Outcome.DIFFERS), (Verdict.NO_SIGNATURE_CHECK, None, Outcome.AGREES)),
        VRF_V2_5: (
            (*key_only, Outcome.DIFFERS),
            (Verdict.NO_SIGNATURE_CHECK, None, Outcome.AGREES),
        ),
        CHAINFLIP: (
            (*key_only, Outcome.AGREES),
            (Verdict.NO_SIGNATURE_CHECK, None, Outcome.DIFFERS),
        ),
    }


def test_third_scan_changed_these_answers_and_added_these_lines(
    second_rows: list[Row], third_rows: list[Row]
) -> None:
    before = {row.label.address: row.record for row in second_rows}
    after = {row.label.address: row.record for row in third_rows}
    assert _sinks(before[ZERO_EX_V2]) == [
        ("Exchange.sol", 2581, "ecrecover", "KEY_ONLY"),
        ("Exchange.sol", 2599, "ecrecover", "KEY_ONLY"),
    ]
    assert _sinks(after[ZERO_EX_V2]) == [
        ("Exchange.sol", 2581, "ecrecover", "KEY_OR_CONTRACT"),
        ("Exchange.sol", 2599, "ecrecover", "KEY_OR_CONTRACT"),
        ("Exchange.sol", 2674, "isValidSignature", "KEY_OR_CONTRACT"),
        ("Exchange.sol", 2745, "isValidSignature", "KEY_OR_CONTRACT"),
    ]
    for address, name, lines in (
        (VRF_V2, "VRFCoordinatorV2", (274, 439)),
        (VRF_V2_5, "VRFCoordinatorV2_5", (280, 442)),
        (CHAINFLIP, "KeyManager", (137,)),
    ):
        assert after[address].name == name
        was = [sink for sink in _sinks(before[address]) if sink[2] == "ecrecover"]
        now = [sink for sink in _sinks(after[address]) if sink[2] == "ecrecover"]
        assert [(sink[1], sink[3]) for sink in was] == [(line, "KEY_ONLY") for line in lines]
        assert [(sink[1], sink[3]) for sink in now] == [(line, "NOT_APPLICABLE") for line in lines]
        # Every other line of the contract is answered as it was.
        assert [sink for sink in _sinks(before[address]) if sink[2] != "ecrecover"] == [
            sink for sink in _sinks(after[address]) if sink[2] != "ecrecover"
        ]
    assert [sink[0] for sink in _sinks(after[CHAINFLIP])] == ["SchnorrSECP256K1.sol"]


def test_notes_list_each_address_the_third_scan_changed(
    second_rows: list[Row], third_rows: list[Row]
) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[notes.index("### Third scan") : notes.index("### The agreement that was lost")]
    listed = [line for line in section.splitlines() if line.startswith("| `0x")]
    before = {row.label.address: row for row in second_rows}
    after = {row.label.address: row for row in third_rows}
    assert len(listed) == 4
    for address in (ZERO_EX_V2, VRF_V2, VRF_V2_5, CHAINFLIP):
        (line,) = [line for line in listed if f"`{address}`" in line]
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        assert len(cells) == 5
        assert cells[1] == f"`{after[address].label.ecdsa_order.value}`"
        assert cells[2] == f"`{before[address].record.verdict.value}`"
        assert cells[3] == f"`{after[address].record.verdict.value}`"
        agrees = after[address].outcome == Outcome.AGREES
        assert cells[4].startswith("Agrees now") is agrees
        assert cells[4].startswith("Differs now. It agreed before.") is not agrees
    assert "Four addresses changed, and no other." in section
    assert "Three differences went and one agreement was lost." in section
    assert "No source differs from the second scan." in section
    assert "(lines 2674 and 2745)" in section


def test_notes_say_which_agreement_was_lost_and_leave_the_answer_open(
    third_rows: list[Row],
) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[notes.index("### The agreement that was lost") : notes.index("### Fourth scan")]
    flat = " ".join(section.split())
    still = [row for row in third_rows if row.outcome == Outcome.DIFFERS]
    assert {row.label.address: row.record.name for row in still} == {
        ETHERDELTA: "EtherDelta",
        CHAINFLIP: "KeyManager",
    }
    assert "The two differences that remain are EtherDelta and Chainflip." in flat
    assert "`SchnorrSECP256K1.sol`" in flat
    assert "at line 137" in flat
    assert "This is a signature check, and only the holder of a secp256k1 key can pass it." in flat
    assert "The scanner cannot tell the line from the VRF's" in flat
    assert "So #179 moved all three contracts together." in flat
    assert "Which of the two the scanner should say is open." in flat
    assert (
        "the verdict `NO_SIGNATURE_CHECK` says less about the Chainflip contract than is true"
        in flat
    )
    assert "(It was settled after this scan: see the fourth.)" in flat
    limits = " ".join(notes[notes.index("## Limits") :].split())
    assert "gets one answer, `KEY_ONLY`, whether it verifies a Schnorr signature" in limits
    assert "gets one answer whether it verifies a proof" not in limits


# --- The fourth scan (#189) -----------------------------------------------------------------------

ORDER_SENTENCES = ("tries the key first", "tests an account's code before")


def test_fourth_scan_differs_from_the_third_at_three_addresses_and_nowhere_else(
    third_rows: list[Row], open_rows: list[Row]
) -> None:
    changed = {}
    for before, after in zip(third_rows, open_rows, strict=True):
        assert before.label == after.label
        assert before.record.status == after.record.status
        # No source changed, no contract was added, and none stopped or started forwarding.
        assert [
            (item.address, item.role, item.name, item.sources_digest, item.forwards_calls)
            for item in before.record.contracts
        ] == [
            (item.address, item.role, item.name, item.sources_digest, item.forwards_calls)
            for item in after.record.contracts
        ]
        assert before.record.unscanned == after.record.unscanned
        was = (before.record.verdict, before.record.scope, _sinks(before.record))
        now = (after.record.verdict, after.record.scope, _sinks(after.record))
        if was != now:
            changed[after.label.address] = (
                (before.record.verdict, before.record.scope, before.outcome),
                (after.record.verdict, after.record.scope, after.outcome),
            )
    nothing = (Verdict.NO_SIGNATURE_CHECK, None)
    key_only = (Verdict.KEY_ONLY_PATH, KeyOnlyScope.EVERY_CHECK)
    assert changed == {
        CHAINFLIP: ((*nothing, Outcome.DIFFERS), (*key_only, Outcome.AGREES)),
        VRF_V2: ((*nothing, Outcome.AGREES), (*key_only, Outcome.DIFFERS)),
        VRF_V2_5: ((*nothing, Outcome.AGREES), (*key_only, Outcome.DIFFERS)),
    }


def test_fourth_scan_changed_one_line_at_each_of_the_three(
    third_rows: list[Row], open_rows: list[Row]
) -> None:
    before = {row.label.address: row.record for row in third_rows}
    after = {row.label.address: row.record for row in open_rows}
    for address, equation, product in (
        (CHAINFLIP, 137, None),
        (VRF_V2, 439, 274),
        (VRF_V2_5, 442, 280),
    ):
        was = {sink[1]: sink[3] for sink in _sinks(before[address]) if sink[2] == "ecrecover"}
        now = {sink[1]: sink[3] for sink in _sinks(after[address]) if sink[2] == "ecrecover"}
        assert was == dict.fromkeys(was, "NOT_APPLICABLE")
        assert now.pop(equation) == "KEY_ONLY"
        assert now == ({} if product is None else {product: "NOT_APPLICABLE"})
        (line,) = [
            sink
            for item in after[address].contracts
            for sink in item.sinks
            if sink.line == equation and sink.pattern == "ecrecover"
        ]
        assert line.note.startswith("Checks an equation on a secp256k1 key with ecrecover")
        assert "only the holder of that key can pass this line" in line.note
        assert "Recovers the signer" not in line.note


def test_fourth_scan_changed_no_other_note_but_to_add_the_order(
    third_rows: list[Row], open_rows: list[Row]
) -> None:
    extended = 0
    reworded = {}
    for before, after in zip(third_rows, open_rows, strict=True):
        was = [sink for item in before.record.contracts for sink in item.sinks]
        now = [sink for item in after.record.contracts for sink in item.sinks]
        assert len(was) == len(now)
        for old, new in zip(was, now, strict=True):
            if old.signer_support != new.signer_support:
                assert after.label.address in (CHAINFLIP, VRF_V2, VRF_V2_5)
            elif new.order == SignerOrder.NOT_READ:
                if new.note != old.note:
                    reworded[(after.label.address, new.line)] = new.note
            else:
                extended += 1
                assert new.signer_support.value == "KEY_OR_CONTRACT"
                assert new.note.startswith(old.note + " ")
                added = new.note[len(old.note) :]
                assert sum(sentence in added for sentence in ORDER_SENTENCES) == 1
                assert (ORDER_SENTENCES[0] in added) is (new.order == SignerOrder.KEY_FIRST)
    assert extended == 32
    # The two lines that multiply a point say so in new words (#183).
    assert set(reworded) == {(VRF_V2, 274), (VRF_V2_5, 280)}
    assert all(note.startswith("Calls ecrecover with a zero hash") for note in reworded.values())


def test_notes_list_each_address_the_fourth_scan_changed(
    third_rows: list[Row], open_rows: list[Row]
) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[
        notes.index("### Fourth scan") : notes.index("### What the fourth scan gave up")
    ]
    listed = [line for line in section.splitlines() if line.startswith("| `0x")]
    before = {row.label.address: row for row in third_rows}
    after = {row.label.address: row for row in open_rows}
    assert len(listed) == 3
    for address in (CHAINFLIP, VRF_V2, VRF_V2_5):
        (line,) = [line for line in listed if f"`{address}`" in line]
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        assert len(cells) == 5
        assert cells[1] == f"`{after[address].label.ecdsa_order.value}`"
        assert cells[2] == f"`{before[address].record.verdict.value}`"
        assert cells[3] == f"`{after[address].record.verdict.value}`"
        agrees = after[address].outcome == Outcome.AGREES
        assert cells[4].startswith("Agrees again.") is agrees
        assert cells[4].startswith("Differs again") is not agrees
    flat = " ".join(section.split())
    assert "Three addresses changed, and no other." in flat
    assert "One difference went and two came back" in flat
    assert "agrees at one address fewer than the third" in flat
    assert "No source differs from the third scan." in flat
    assert "scanned again on 21 December 2026" in flat
    for text in ("Line 137 of `SchnorrSECP256K1.sol`", "Line 439 of `VRF.sol`", "Line 274", "442"):
        assert text in flat
    assert "line 280 stays `NOT_APPLICABLE`" in flat


def test_notes_say_what_the_fourth_scan_gave_up(
    third_rows: list[Row], open_rows: list[Row]
) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[
        notes.index("### What the fourth scan gave up") : notes.index(
            "### The order of the two checks, in the fourth scan"
        )
    ]
    flat = " ".join(section.split())
    still = [row for row in open_rows if row.outcome == Outcome.DIFFERS]
    assert {row.label.address: row.record.name for row in still} == {
        ETHERDELTA: "EtherDelta",
        VRF_V2: "VRFCoordinatorV2",
        VRF_V2_5: "VRFCoordinatorV2_5",
    }
    assert "The three differences that remain are EtherDelta and the two Chainlink" in flat
    assert tally(open_rows).agrees == tally(third_rows).agrees - 1
    assert "The figure is one lower than the third scan's" in flat
    assert "it was lowered by a choice, not by a discovery in the sources" in flat
    assert "the two rows still count as differences, and they are counted so" in flat
    assert "They label them `n/a`" in flat
    assert all(row.label.ecdsa_order == EcdsaOrder.NOT_APPLICABLE for row in still[:1] + still[2:])


def test_notes_give_the_order_of_the_two_checks_in_the_fourth_scan(
    open_rows: list[Row], split: Split
) -> None:
    heading = "### The order of the two checks, in the fourth scan"
    stated = _notes_table("| Their label | Rows | Order read |", heading)
    assert set(stated) == {order.value for order in THEIR_ORDER} | {"Both"}
    for name, cells in stated.items():
        counted = order_tally(
            [row for row in open_rows if name in ("Both", row.label.ecdsa_order.value)]
        )
        assert cells == [
            counted.rows,
            counted.read,
            counted.agrees,
            counted.strictly,
            counted.differs,
            counted.not_read,
            counted.not_settled,
            counted.not_scanned,
        ]
    counted = order_tally(open_rows)
    assert (counted.rows, counted.read, counted.agrees, counted.differs) == (13, 9, 9, 0)
    rest = order_tally(unseen(open_rows, split))
    assert (rest.read, rest.agrees, rest.strictly) == (5, 5, 5)
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[notes.index(heading) : notes.index("### A wider rule for forwarding")]
    flat = " ".join(section.split())
    assert "13 rows of the open half have one of their two labels that name an order." in flat
    assert "An order was read at nine of the 13 addresses, and at all nine it is the order" in flat
    assert "Four of the nine are among the eight addresses compared before the split." in flat
    assert "Leaving those out: five of five." in flat
    assert "This is not a blind figure" in flat


def test_notes_name_the_address_where_no_order_was_read(open_rows: list[Row]) -> None:
    unread = [row for row in open_rows if row.order == OrderOutcome.NOT_READ]
    assert [(row.label.address, row.label.ecdsa_order.value) for row in unread] == [
        (LIDO, "code_check_first")
    ]
    (row,) = unread
    assert row.outcome == Outcome.AGREES
    assert [
        (sink[0], sink[1], sink[2], sink[3]) for sink in _sinks(row.record) if sink[2] != "ECDSA."
    ] == [
        ("StETHPermit.sol", 110, "isValidSignature", "KEY_OR_CONTRACT"),
        ("ECDSA.sol", 40, "ecrecover", "KEY_OR_CONTRACT"),
    ]
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    assert f"Lido stETH (`{LIDO}`), labelled `code_check_first`" in notes
    assert "Line 110 of `StETHPermit.sol` is reported as the ERC-1271 check" in notes
    limits = notes[notes.index("## Limits") :]
    assert "Two checks on one line are not put in order, as at Lido stETH." in limits
    assert "does not tell `ecrecover_first_then_1271` from `code_check_first`" not in notes


def test_notes_name_the_orders_read_where_their_label_names_none(open_rows: list[Row]) -> None:
    extra = {
        row.label.address: (row.record.name, row.label.ecdsa_order.value, set(row.record.orders))
        for row in open_rows
        if row.order is None and row.record.orders
    }
    assert extra == {
        ANGSTROM: ("Angstrom", "signer_selects_scheme", {SignerOrder.CODE_FIRST}),
        ZERO_EX_V2: ("Exchange", "signer_selects_scheme", {SignerOrder.KEY_FIRST}),
        BEBOP: ("BebopSettlement", "signer_selects_scheme", {SignerOrder.KEY_FIRST}),
    }
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    assert "An order was also read at three addresses whose label names none." in notes
    assert "At Angstrom the order is `CODE_FIRST`, from Solady's `SignatureCheckerLib`." in notes
    assert "At the 0x v2 `Exchange` and at Bebop it is `KEY_FIRST`" in notes
    assert "The signer chooses, as their label says." in notes
    limits = notes[notes.index("## Limits") :]
    assert "the order read is the order the branches are written in" in limits


def test_notes_state_what_counting_more_as_forwarding_would_cost(open_rows: list[Row]) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[notes.index("### A wider rule for forwarding") : notes.index("## Limits")]
    flat = " ".join(section.split())
    scanned = [row for row in open_rows if row.record.contracts]
    contracts = {item.address for row in scanned for item in row.record.contracts}
    assert (len(scanned), len(contracts)) == (154, 187)
    assert "the 187 contracts the fourth scan read" in flat
    assert "the contract at each of the 154 scanned addresses, and their implementations" in flat
    assert len(RUN_OTHER_CODE) == 20 and contracts >= RUN_OTHER_CODE
    assert "That is 20 contracts, and none of them hands on a call it does not recognise." in flat
    resting = [
        row for row in scanned if any(c.address in RUN_OTHER_CODE for c in row.record.contracts)
    ]
    assert len(resting) == 37
    assert all(row.outcome == Outcome.AGREES for row in resting)
    assert not any(
        item.forwards_calls and item.address in RUN_OTHER_CODE
        for row in scanned
        for item in row.record.contracts
    )
    assert "37 rows of the open half rest on them." in flat
    assert "All 37 are settled, and all 37 agree with their label." in flat
    verdicts = Counter(row.record.verdict for row in resting)
    assert verdicts == {
        Verdict.CONTRACT_SIGNERS_ACCEPTED: 24,
        Verdict.KEY_ONLY_PATH: 11,
        Verdict.NO_SIGNATURE_CHECK: 2,
    }
    assert "26 of those verdicts would become `UNDETERMINED`" in flat
    assert "the other 11, which are `KEY_ONLY_PATH`" in flat
    unsettled = sum(row.outcome == Outcome.NOT_SETTLED for row in open_rows)
    assert f"None of the {unsettled} verdicts that are not settled today would be settled." in flat
    assert "in 4 contracts" in flat and "in 19 contracts" in flat
    assert "so no test holds these counts" in flat
    assert "So neither shape is counted as forwarding, and the scanner was not changed." in flat
    limits = " ".join(notes[notes.index("## Limits") :].split())
    assert "is not counted as forwarding. That is a choice" in limits


def test_each_forwarder_is_recorded_as_one_with_no_implementation(open_rows: list[Row]) -> None:
    by_address = {row.label.address: row.record for row in open_rows}
    for address, name in FORWARDERS.items():
        record = by_address[address]
        assert [(item.name, item.role, item.forwards_calls) for item in record.contracts] == [
            (name, "contract", True)
        ]
        assert record.unscanned == []


def test_notes_count_the_contracts_that_forward(open_rows: list[Row]) -> None:
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    scanned = [row.record for row in open_rows if row.record.contracts]
    forwarding = [record for record in scanned if record.contracts[0].forwards_calls]
    named = [record for record in forwarding if len(record.contracts) > 1 or record.unscanned]
    assert (len(scanned), len(forwarding), len(named)) == (154, 59, 54)
    assert "59 of the 154 scanned contracts forward their calls." in notes
    assert "Sourcify names an implementation for 54 of them" in notes
    # Where Sourcify does name one, the contract at the address is seen to forward: none missed.
    proxies = [record for record in scanned if len(record.contracts) > 1 or record.unscanned]
    assert proxies == named
    assert not any(item.forwards_calls for record in scanned for item in record.contracts[1:])
    alone = {record.address for record in forwarding} - {record.address for record in named}
    assert alone == set(FORWARDERS) | {KEEPER}
    assert f"`KeeperRegistry2_1` (`{KEEPER}`) kept `KEY_ONLY_PATH`" in notes
    assert "Five addresses changed, and no other." in notes
    assert "No agreement was lost." in notes


def _notes_table(heading: str, section: str) -> dict[str, list[int]]:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    notes = notes[notes.index(section) :]
    table = notes[notes.index(heading) :]
    table = table[: table.index("\n\n")]
    rows = {}
    for line in table.splitlines()[2:]:
        name, *cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        rows[name] = [int(cell) for cell in cells]
    return rows


@pytest.mark.parametrize(
    ("section", "rows_fixture"),
    [
        ("### First scan", "first_rows"),
        ("### Second scan", "second_rows"),
        ("### Third scan", "third_rows"),
        ("### Fourth scan", "open_rows"),
    ],
)
def test_notes_give_each_scan_by_label(
    section: str, rows_fixture: str, request: pytest.FixtureRequest
) -> None:
    rows: list[Row] = request.getfixturevalue(rows_fixture)
    stated = _notes_table("| Their label | Rows | Scanned and settled |", section)
    assert set(stated) == {order.value for order in EcdsaOrder} | {"All"}
    for name, cells in stated.items():
        part = [row for row in rows if name in ("All", row.label.ecdsa_order.value)]
        counted = tally(part)
        assert cells == [
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.strictly,
            counted.differs,
            counted.not_settled,
            counted.not_scanned,
        ]


# --- The held half, scanned once (#195) -----------------------------------------------------------

HELD_SCAN_SHA256 = "5c3d45a1793c4a320e1518ef83f2a065ddf99db8f3a74ddaa51a08ddd80be7e4"
"""The held half was scanned once, and the file is kept as that scan wrote it."""

HELD_SCANNER_COMMIT = "753059bbb587ecb1e7f863fb90ca7635c5c120f6"
HELD_HEADING = "## The held half, scanned once"
AZTEC = "0x06ef1dcf87e419c48b94a331b252819fadbd63ef"
AMM_WRAPPER = "0x4a14347083b80e5216ca31350a2d21702ac3650d"
ETHENA_MINTING = "0xe3490297a08d6fc8da46edb7b6142e4f461b62d3"


@pytest.fixture(scope="module")
def held_rows(labels: TheirLabels, split: Split) -> list[Row]:
    return compare(labels, split, load_run(HELD_RESULTS_PATH))


@pytest.fixture(scope="module")
def open_digests() -> set[str]:
    """The digest of each set of sources the fourth scan read in the open half."""
    run = load_run(OPEN_RESULTS_PATH)
    return {found.sources_digest for record in run.records for found in record.contracts}


def _held_notes() -> str:
    """The notes on the held half, on one line."""
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    return " ".join(notes[notes.index(HELD_HEADING) : notes.index("## Limits")].split())


def _read_before(row: Row, digests: set[str]) -> bool:
    """Whether every contract scanned at the address was read in the open half."""
    return all(found.sources_digest in digests for found in row.record.contracts)


def test_held_half_is_kept_as_its_one_scan_wrote_it(labels: TheirLabels, split: Split) -> None:
    assert hashlib.sha256(HELD_RESULTS_PATH.read_bytes()).hexdigest() == HELD_SCAN_SHA256
    run = load_run(HELD_RESULTS_PATH)
    assert run.half == Half.HELD
    assert run.labels_sha256 == labels.sha256
    assert [record.address for record in run.records] == split.held
    stored = HELD_RESULTS_PATH.read_text(encoding="utf-8")
    assert stored == run.model_dump_json(indent=2) + "\n"
    assert CuratedRun.model_validate_json(run.model_dump_json()) == run
    assert Counter(record.status for record in run.records) == {
        Status.SCANNED: 143,
        Status.NOT_VERIFIED: 68,
        Status.NOT_USABLE: 1,
    }
    assert Counter(record.verdict for record in run.records) == {
        Verdict.NOT_SCANNED: 69,
        Verdict.KEY_ONLY_PATH: 61,
        Verdict.NO_SIGNATURE_CHECK: 44,
        Verdict.CONTRACT_SIGNERS_ACCEPTED: 28,
        Verdict.UNDETERMINED: 10,
    }
    assert Counter(
        sink.order for record in run.records for found in record.contracts for sink in found.sinks
    ) == {SignerOrder.NOT_READ: 572, SignerOrder.KEY_FIRST: 18, SignerOrder.CODE_FIRST: 4}


def test_held_half_keeps_no_source_and_no_path_of_a_developer() -> None:
    stored = HELD_RESULTS_PATH.read_text(encoding="utf-8")
    assert "/Users/" not in stored and "/home/" not in stored and ":\\\\" not in stored
    assert "pragma solidity" not in stored and "SPDX-License-Identifier" not in stored
    # Each record names its sources by a digest and holds none of their text.
    keys = {
        key
        for record in json.loads(stored)["records"]
        for found in record["contracts"]
        for key in found
    }
    assert "sources" not in keys and "sources_digest" in keys


def test_held_half_holds_no_address_of_the_open_half(split: Split) -> None:
    opened = set(split.open)
    for record in load_run(HELD_RESULTS_PATH).records:
        assert record.address not in opened
        assert not opened & {found.address for found in record.contracts}
        assert not opened & {missing.address for missing in record.unscanned}


def test_held_scan_agreement_is_what_the_notes_say(
    held_rows: list[Row], open_rows: list[Row], split: Split
) -> None:
    counted = tally(held_rows)
    assert (counted.rows, counted.answered, counted.agrees, counted.strictly) == (
        212,
        133,
        132,
        125,
    )
    assert (counted.differs, counted.not_settled, counted.not_scanned) == (1, 10, 69)
    # No address of the held half was compared before the split, so nothing is left out.
    assert unseen(held_rows, split) == held_rows
    current = tally(open_rows)
    flat = _held_notes()
    assert (
        "In the held half the verdict agrees with their label for 132 of the 133 settled "
        "addresses, and for 125 strictly." in flat
    )
    assert f"with the same scanner, gave {current.agrees} of {current.answered}." in flat and (
        current.agrees,
        current.answered,
    ) == (139, 142)
    assert (
        "Of the 212 addresses, 143 were scanned. 68 are not verified on Sourcify and 1 has "
        "source the scanner cannot use." in flat
    )


def test_notes_give_the_held_half_by_label(held_rows: list[Row]) -> None:
    stated = _notes_table("| Their label | Rows | Scanned and settled |", HELD_HEADING)
    assert set(stated) == {order.value for order in EcdsaOrder} | {"All"}
    for name, cells in stated.items():
        counted = tally([row for row in held_rows if name in ("All", row.label.ecdsa_order.value)])
        assert cells == [
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.strictly,
            counted.differs,
            counted.not_settled,
            counted.not_scanned,
        ]


def test_notes_give_the_held_half_by_confidence(held_rows: list[Row]) -> None:
    stated = _notes_table("| Their confidence | Rows | Scanned and settled |", HELD_HEADING)
    assert set(stated) == {confidence.value for confidence in Confidence}
    for name, cells in stated.items():
        counted = tally([row for row in held_rows if row.label.confidence.value == name])
        assert cells == [
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.differs,
            counted.not_settled,
            counted.not_scanned,
        ]


def test_notes_say_how_the_held_scan_was_made(split: Split) -> None:
    flat = _held_notes()
    assert "The held half was scanned on 22 December 2026, once." in flat
    assert f"at commit `{HELD_SCANNER_COMMIT}`" in flat
    assert f"Its SHA-256 is `{HELD_SCAN_SHA256}`." in flat
    assert len(split.open[::7]) == 32
    assert "every seventh address of the open half, 32 in all, was scanned again" in flat
    assert "nothing in the scanner and no rule of the comparison was changed" in flat
    assert "(#195) changes no file under `src/`" in flat
    assert (
        "The five changes to the scanner that followed the first scan of the open half (#173, "
        "#177, #179, #183 and #185) and the rule for the order (#187) were all merged before "
        "this scan." in flat
    )
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    assert (
        "| `held_results.json` | What the scanner found at each address of the held half" in notes
    )
    assert "A change made after that date cannot be scored on it as unseen." in notes
    assert "The held half is where it is measured, [below]" in notes
    assert "The held half is where it will be measured" not in notes


def test_notes_say_how_much_of_the_held_code_had_been_read(
    held_rows: list[Row], open_digests: set[str]
) -> None:
    scanned = [row for row in held_rows if row.record.contracts]
    before = [row for row in scanned if _read_before(row, open_digests)]
    fresh = [row for row in scanned if not _read_before(row, open_digests)]
    assert (len(scanned), len(before), len(fresh)) == (143, 32, 111)
    assert Counter(row.outcome for row in before) == {Outcome.AGREES: 30, Outcome.NOT_SETTLED: 2}
    counted = tally(fresh)
    assert (counted.answered, counted.agrees, counted.differs, counted.not_settled) == (
        103,
        102,
        1,
        8,
    )
    flat = _held_notes()
    assert (
        "Of the 143 held addresses that were scanned, 32 run only contracts whose sources the "
        "fourth scan had already read at an open address: 30 of those agree and 2 are not "
        "settled." in flat
    )
    assert (
        "Among those 111, the verdict agrees for 102 of the 103 that are settled, 1 differs and "
        "8 are not settled." in flat
    )
    assert "so 102 of 103 is the figure for contracts not read before and not for lines" in flat
    # A file of the same name is reported in both halves, as the notes say of ECDSA.sol.
    for path in (HELD_RESULTS_PATH, OPEN_RESULTS_PATH):
        run = load_run(path)
        assert any(
            sink.source.endswith("/ECDSA.sol")
            for record in run.records
            for found in record.contracts
            for sink in found.sinks
        )
    limits = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    limits = " ".join(limits[limits.index("## Limits") :].split())
    assert (
        "32 of the 143 scanned addresses of the held half run only contracts already read in "
        "the open half." in limits
    )
    assert "cannot be scored on it as a blind figure" in limits


def test_notes_read_the_one_difference_of_the_held_half(held_rows: list[Row]) -> None:
    differing = [row for row in held_rows if row.outcome == Outcome.DIFFERS]
    assert [row.label.address for row in differing] == [AZTEC]
    row = differing[0]
    assert row.label.ecdsa_order == EcdsaOrder.SIGNER_SELECTS_SCHEME
    assert row.label.confidence == Confidence.HIGH
    assert row.label.reliance == Reliance.ALTERNATIVE_EXISTS
    assert (row.record.verdict, row.record.scope) == (
        Verdict.KEY_ONLY_PATH,
        KeyOnlyScope.EVERY_CHECK,
    )
    assert not row.record.accepts_a_contract
    (found,) = row.record.contracts
    assert (found.name, found.sources_published, found.sources_scanned) == (
        "GovernanceProposer",
        47,
        47,
    )
    key_only = [
        (sink.source.rsplit("/", 1)[-1], sink.line)
        for sink in found.sinks
        if sink.signer_support.value == "KEY_ONLY"
    ]
    assert ("SignatureLib.sol", 25) in key_only
    assert {sink.signer_support.value for sink in found.sinks} == {"KEY_ONLY", "NOT_APPLICABLE"}
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[notes.index("### The one difference, read after the scan") :]
    section = section[: section.index("### What was not settled")]
    assert (
        f"| `{AZTEC}` Aztec Network L1 governance | `signer_selects_scheme` | `KEY_ONLY_PATH` | "
        "Contract `GovernanceProposer`, 47 sources." in section
    )
    assert "(line 25 of `SignatureLib.sol`)" in section
    assert section.count("\n| `0x") == 1
    flat = " ".join(section.split())
    assert "This reading was done after the scan was stored." in flat
    assert "It changed nothing in the scanner or in the counts." in flat
    assert "Whether a proposer at Aztec can be a contract was not checked." in flat


def test_notes_say_what_the_held_half_left_unsettled_and_unscanned(held_rows: list[Row]) -> None:
    unsettled = [row.record for row in held_rows if row.outcome == Outcome.NOT_SETTLED]
    assert len(unsettled) == 10
    assert sum(bool(record.unscanned) for record in unsettled) == 7
    alone = [record for record in unsettled if not record.unscanned]
    assert [[found.name for found in record.contracts] for record in alone] == [
        ["Proxy"],
        ["EternalStorageProxy"],
        ["Proxy"],
    ]
    assert all(record.contracts[0].forwards_calls for record in alone)
    low = [row for row in held_rows if row.label.confidence == Confidence.LOW]
    assert len(low) == 33
    assert sum(row.outcome == Outcome.NOT_SCANNED for row in low) == 26
    assert sum(row.outcome in (Outcome.AGREES, Outcome.DIFFERS) for row in low) == 2
    counted = tally(held_rows)
    assert counted.not_scanned + counted.not_settled == 79
    flat = _held_notes()
    assert "Ten verdicts are `UNDETERMINED`. Seven are a proxy whose implementation is not" in flat
    assert "The other three pass every call on (`Proxy`, `EternalStorageProxy` and `Proxy`)" in flat
    assert "69 addresses were not scanned, so 79 of the 212 rows give no comparison." in flat
    assert "26 of the 33 low-confidence rows were not scanned, and only 2 were settled." in flat


def test_notes_give_the_order_of_the_two_checks_in_the_held_half(
    held_rows: list[Row], open_digests: set[str]
) -> None:
    heading = "### The order of the two checks, in the held half"
    stated = _notes_table("| Their label | Rows | Order read |", heading)
    assert set(stated) == {order.value for order in THEIR_ORDER} | {"Both"}
    for name, cells in stated.items():
        counted = order_tally(
            [row for row in held_rows if name in ("Both", row.label.ecdsa_order.value)]
        )
        assert cells == [
            counted.rows,
            counted.read,
            counted.agrees,
            counted.strictly,
            counted.differs,
            counted.not_read,
            counted.not_settled,
            counted.not_scanned,
        ]
    counted = order_tally(held_rows)
    assert (counted.rows, counted.read, counted.agrees, counted.strictly) == (9, 7, 7, 7)
    assert (counted.differs, counted.not_read, counted.not_settled, counted.not_scanned) == (
        0,
        0,
        0,
        2,
    )
    read = [row for row in held_rows if row.order == OrderOutcome.AGREES]
    missing = [row for row in held_rows if row.order == OrderOutcome.NOT_SCANNED]
    assert all(row.record.status == Status.NOT_VERIFIED for row in missing)
    # The contract that holds the check is the last one scanned at each address.
    assert not any(row.record.contracts[-1].sources_digest in open_digests for row in read)
    assert sum(row.record.contracts[-1].name == "Permit2" for row in read) == 2
    behind = [row for row in read if len(row.record.contracts) > 1]
    assert sorted(row.record.contracts[-1].name for row in behind) == ["SUsds", "Usds"]
    assert all(row.record.contracts[0].sources_digest in open_digests for row in behind)
    flat = _held_notes()
    assert "Nine rows of the held half have one of their two labels that name an order." in flat
    assert "An order was read at seven of the nine addresses, and at all seven it is the" in flat
    assert "The other two are not verified on Sourcify." in flat
    assert "This is the blind figure for the order" in flat
    assert "Seven rows are few." in flat
    assert "None of the seven contracts that hold a check had been read before." in flat


def test_notes_name_the_orders_read_in_the_held_half_where_their_label_names_none(
    held_rows: list[Row],
) -> None:
    others = {
        row.label.address: row
        for row in held_rows
        if row.record.orders and row.label.ecdsa_order not in THEIR_ORDER
    }
    assert sorted(others) == [AMM_WRAPPER, ETHENA_MINTING]
    for row in others.values():
        assert row.label.ecdsa_order == EcdsaOrder.SIGNER_SELECTS_SCHEME
        assert row.record.orders == {SignerOrder.KEY_FIRST}
        assert row.order is None
    assert others[AMM_WRAPPER].record.contracts[-1].name == "AMMWrapperWithPath"
    assert others[ETHENA_MINTING].record.contracts[-1].name == "EthenaMinting"
    flat = _held_notes()
    assert f"Tokenlon's `AMMWrapperWithPath` (`{AMM_WRAPPER}`)" in flat
    assert f"Ethena's `EthenaMinting` (`{ETHENA_MINTING}`)" in flat
    assert "both were read as `KEY_FIRST`, and neither is compared" in flat
    assert "Their sources were not read by hand." in flat


def test_notes_give_both_halves_together(held_rows: list[Row], open_rows: list[Row]) -> None:
    stated = _notes_table("| Half | Rows | Scanned and settled |", "### Both halves together")
    parts = {
        "Open, fourth scan": open_rows,
        "Held, its one scan": held_rows,
        "Both": open_rows + held_rows,
    }
    assert list(stated) == list(parts)
    for name, rows in parts.items():
        counted = tally(rows)
        assert stated[name] == [
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.strictly,
            counted.differs,
            counted.not_settled,
            counted.not_scanned,
        ]
    whole = tally(open_rows + held_rows)
    assert (whole.rows, whole.answered, whole.agrees, whole.differs) == (433, 275, 271, 4)
    assert whole.not_settled + whole.not_scanned == 158
    orders = order_tally(open_rows + held_rows)
    assert (orders.rows, orders.read, orders.agrees) == (22, 16, 16)
    differing = sorted(
        row.label.address for row in open_rows + held_rows if row.outcome == Outcome.DIFFERS
    )
    assert differing == sorted([AZTEC, ETHERDELTA, VRF_V2, VRF_V2_5])
    flat = _held_notes()
    assert "the verdict agrees for 271 of the 275 settled addresses" in flat
    assert "Only the held row is blind." in flat
    assert (
        "The four differences are EtherDelta, Aztec's `GovernanceProposer` and the two "
        "Chainlink coordinators." in flat
    )
    assert "both halves give 16 of 16 read, out of 22 rows that name one" in flat
    limits = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    limits = " ".join(limits[limits.index("## Limits") :].split())
    assert "271 of 275 says the two seldom contradict each other." in limits
    assert "158 of the 433 addresses gave no comparison at all" in limits


def test_notes_have_the_sections_in_order() -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    headings = [
        "## The open half",
        "### First scan",
        "### The eight differences, read",
        "### Second scan",
        "### Third scan",
        "### The agreement that was lost",
        "### Fourth scan",
        "### What the fourth scan gave up",
        "### The order of the two checks, in the fourth scan",
        "### A wider rule for forwarding, measured and not added",
        "## The held half, scanned once",
        "### What is blind in the held figure, and what is not",
        "### The one difference, read after the scan",
        "### What was not settled, and what was not scanned",
        "### The order of the two checks, in the held half",
        "### Both halves together",
        "## Limits",
    ]
    places = [notes.index(heading) for heading in headings]
    assert places == sorted(places)
    assert all(notes.count(heading) == 1 for heading in headings)


def test_notes_give_the_first_scan_by_confidence(first_rows: list[Row]) -> None:
    stated = _notes_table("| Their confidence | Rows | Scanned and settled |", "### First scan")
    assert set(stated) == {confidence.value for confidence in Confidence}
    for name, cells in stated.items():
        counted = tally([row for row in first_rows if row.label.confidence.value == name])
        assert cells == [
            counted.rows,
            counted.answered,
            counted.agrees,
            counted.differs,
            counted.not_settled,
            counted.not_scanned,
        ]


def test_notes_list_every_difference_with_its_label_and_verdict(
    first_rows: list[Row], second_rows: list[Row]
) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[notes.index("### The eight differences, read") : notes.index("### Second scan")]
    listed = [line for line in section.splitlines() if line.startswith("| `0x")]
    differing = [row for row in first_rows if row.outcome == Outcome.DIFFERS]
    assert len(listed) == len(differing) == 8
    for row in differing:
        (line,) = [line for line in listed if f"`{row.label.address}`" in line]
        cells = [cell.strip() for cell in line.replace("\\|", "").strip("|").split("|")]
        assert len(cells) == 5
        assert cells[1] == f"`{row.label.ecdsa_order.value}`"
        assert cells[2] == f"`{row.record.verdict.value}`"
        assert f"`{row.record.name}`" in cells[3]
        forwards = row.label.address in FORWARDERS
        assert ("`delegatecall" in cells[3] or "delegatecall(" in cells[3]) is forwards
        assert (cells[4] == "The verdict was wrong.") is forwards
    assert "None has been read yet." not in notes
    assert (
        "Seven of the eight are the scanner's error and one is a difference in the question."
        in (section)
    )
    assert "None was found to be an error in their label." in section
    assert "For the first four the label itself was not checked" in section
    still = [row for row in second_rows if row.outcome == Outcome.DIFFERS]
    assert {row.label.address for row in still} == {
        row.label.address for row in differing if row.label.address not in FORWARDERS
    }
    assert sorted(row.record.name for row in still) == [
        "EtherDelta",
        "Exchange",
        "VRFCoordinatorV2",
        "VRFCoordinatorV2_5",
    ]
    assert (
        "The four differences that remain are 0x v2, EtherDelta and the two Chainlink "
        "coordinators." in notes
    )


def test_notes_say_what_the_figures_are_and_are_not(first_rows: list[Row], split: Split) -> None:
    notes = " ".join((LABELS_PATH.parent / "README.md").read_text(encoding="utf-8").split())
    assert "for 138 of the 146 addresses where the scanner gave a verdict" in notes
    assert "and for 134 by the strict rule" in notes
    assert "compared before the split: 131 of 139, and 127 strictly" in notes
    assert (
        "Of the 221 addresses, 154 were scanned. 66 are not verified on Sourcify and 1 has" in notes
    )
    assert "They are not recall or precision" in notes
    assert "The first scan is the measurement." in notes
    assert "so it shows what the fix did and is not a blind figure" in notes
    low = [row for row in first_rows if row.label.confidence == Confidence.LOW]
    unscanned = sum(row.outcome == Outcome.NOT_SCANNED for row in low)
    assert f"{unscanned} of the {len(low)} low-confidence rows are among them" in notes
    assert "There is no `held_results.json`" not in notes
    assert "The held half was scanned once, on 22 December 2026." in notes
    unsettled = [row.record for row in first_rows if row.outcome == Outcome.NOT_SETTLED]
    assert sum(bool(record.unscanned) for record in unsettled) == 6
    assert "six are a proxy whose implementation is not verified on Sourcify" in notes
    assert sorted(r.name for r in unsettled if not r.unscanned) == ["Angstrom", "BebopSettlement"]


def test_notes_state_the_split_the_seed_and_the_source(labels: TheirLabels, split: Split) -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    assert f"- Commit: `{labels.commit}`" in notes
    assert f"- SHA-256 of the file: `{labels.sha256}`" in notes
    assert f"- File: `{labels.path}`" in notes
    assert f"with seed {split.seed}, label by label" in notes
    assert f"That gives {len(split.open)} open and {len(split.held)} held." in notes
    table = notes[notes.index("| Their label | Rows | What it says |") :]
    table = table[: table.index("\n\n")]
    stated = {}
    for line in table.splitlines()[2:]:
        name, rows, _ = [cell.strip() for cell in line.strip("|").split("|", 2)]
        stated[name.strip("`")] = int(rows)
    assert stated == Counter(label.ecdsa_order.value for label in labels.labels)
    counts = Counter(label.confidence for label in labels.labels)
    assert (
        f"They rate {counts[Confidence.HIGH]} rows high confidence, {counts[Confidence.MEDIUM]} "
        f"medium and {counts[Confidence.LOW]} low." in notes
    )


# --- One label ------------------------------------------------------------------------------------


def test_label_round_trips_and_forbids_unknown_fields() -> None:
    label = _label()
    assert TheirLabel.model_validate_json(label.model_dump_json()) == label
    with pytest.raises(ValidationError, match="evidence"):
        _label(evidence="read at source")


@pytest.mark.parametrize(
    "field",
    [
        "address",
        "protocol",
        "contract_name",
        "is_account",
        "function",
        "reliance",
        "ecdsa_order",
        "confidence",
    ],
)
def test_label_needs_every_field(field: str) -> None:
    fields = json.loads(_label().model_dump_json())
    del fields[field]
    with pytest.raises(ValidationError, match=field):
        TheirLabel.model_validate(fields)


@pytest.mark.parametrize(
    "address",
    ["", "0x", "0x" + "A" * 40, "0x" + "a" * 39, "0x" + "a" * 41, "a" * 42, "0x" + "g" * 40, None],
)
def test_label_refuses_an_address_that_is_not_lowercase_hex(address: Any) -> None:
    with pytest.raises(ValidationError):
        _label(address=address)


@pytest.mark.parametrize("field", ["protocol", "contract_name"])
@pytest.mark.parametrize(
    "name",
    ["", "a" * (MAX_NAME_CHARS + 1), "two\nlines", "tab\there", "bell\x07", "a  b", " led", "‮"],
)
def test_label_refuses_a_name_that_is_not_one_plain_line(field: str, name: str) -> None:
    with pytest.raises(ValidationError):
        _label(**{field: name})


def test_label_keeps_a_name_of_the_longest_length() -> None:
    assert MAX_NAME_CHARS == 120
    assert _label(protocol="a" * MAX_NAME_CHARS).protocol == "a" * MAX_NAME_CHARS


@pytest.mark.parametrize("function", ["", "User", "has space", "a-b", "a" * 65, "x;y"])
def test_label_refuses_a_function_that_is_not_a_word(function: str) -> None:
    with pytest.raises(ValidationError):
        _label(function=function)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("reliance", "partial"),
        ("reliance", ""),
        ("ecdsa_order", "ECRECOVER_ONLY"),
        ("ecdsa_order", "na"),
        ("ecdsa_order", ""),
        ("confidence", "certain"),
        ("confidence", "High"),
        ("is_account", "perhaps"),
    ],
)
def test_label_refuses_a_value_that_is_not_one_of_theirs(field: str, value: str) -> None:
    with pytest.raises(ValidationError):
        _label(**{field: value})


def test_their_values_have_stable_names() -> None:
    assert [order.value for order in EcdsaOrder] == [
        "ecrecover_only",
        "signer_selects_scheme",
        "ecrecover_first_then_1271",
        "code_check_first",
        "n/a",
    ]
    assert [reliance.value for reliance in Reliance] == [
        "sole",
        "key_rotation_only",
        "configurable_verifier",
        "alternative_exists",
    ]
    assert [confidence.value for confidence in Confidence] == ["high", "medium", "low"]
    assert [half.value for half in Half] == ["open", "held"]
    assert ALTERNATIVE == {
        EcdsaOrder.SIGNER_SELECTS_SCHEME,
        EcdsaOrder.ECRECOVER_FIRST_THEN_1271,
        EcdsaOrder.CODE_CHECK_FIRST,
    }


# --- The set of labels ----------------------------------------------------------------------------


def test_set_of_labels_round_trips_and_forbids_unknown_fields() -> None:
    kept = _labels(_label(), _label(address=B))
    assert TheirLabels.model_validate_json(kept.model_dump_json()) == kept
    with pytest.raises(ValidationError, match="fetched"):
        TheirLabels.model_validate(json.loads(kept.model_dump_json()) | {"fetched": "today"})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("commit", ""),
        ("commit", "7" * 39),
        ("commit", "7" * 41),
        ("commit", "G" * 40),
        ("commit", "main"),
        ("sha256", ""),
        ("sha256", "5" * 63),
        ("sha256", "5" * 65),
        ("sha256", "Z" * 64),
        ("repository", ""),
        ("repository", "a" * 201),
        ("repository", "a\x00b"),
        ("path", ""),
        ("path", "a" * 201),
        ("path", "a\nb"),
        ("licence", ""),
        ("licence", "a" * 41),
        ("licence", "CC0\x1b"),
        ("labels", []),
    ],
)
def test_set_of_labels_refuses_a_field_out_of_its_limits(field: str, value: Any) -> None:
    fields = json.loads(_labels(_label()).model_dump_json())
    with pytest.raises(ValidationError, match=field):
        TheirLabels.model_validate(fields | {field: value})


def test_set_of_labels_must_be_in_order_with_each_address_once() -> None:
    first, second = _label(address=A), _label(address=B)
    for wrong in ([second, first], [first, first]):
        with pytest.raises(ValidationError, match="in order of address"):
            TheirLabels(
                repository=THEIR_REPOSITORY,
                commit=COMMIT,
                path=THEIR_PATH,
                sha256=SHA,
                licence=THEIR_LICENCE,
                labels=wrong,
            )


def test_set_of_labels_refuses_more_than_the_most(monkeypatch: pytest.MonkeyPatch) -> None:
    assert TheirLabels.model_fields["labels"].metadata[1].max_length == curated_check.MAX_LABELS
    assert curated_check.MAX_LABELS == 5000


# --- Reading their file ---------------------------------------------------------------------------


def test_their_file_is_read_in_order_of_address() -> None:
    read = read_their_csv(_csv({"address": B, "ecdsa_order": "n/a"}, {"address": A}))
    assert [label.address for label in read] == [A, B]
    assert read[1].ecdsa_order == EcdsaOrder.NOT_APPLICABLE
    assert read[0] == _label()


def test_an_address_in_capitals_is_kept_in_lowercase() -> None:
    (label,) = read_their_csv(_csv({"address": " 0x" + "A" * 40 + " "}))
    assert label.address == A


def test_only_the_named_columns_are_read() -> None:
    hostile = "<script>alert(1)</script>\x00"
    (label,) = read_their_csv(_csv({"evidence": hostile}))
    assert hostile not in label.model_dump_json()
    assert set(json.loads(label.model_dump_json())) == set(COLUMNS)


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        ("Uniswap Permit2", "Uniswap Permit2"),
        ("  two   spaces ", "two spaces"),
        ("line\nbreak", "line break"),
        ("bell\x07here", "bell?here"),
        ("‮right to left", "?right to left"),
        ("zero​width", "zero?width"),
        ("", "?"),
        ("   ", "?"),
        ("<img src=x onerror=alert(1)>", "<img src=x onerror=alert(1)>"),
        ("=cmd|' /C calc'!A0", "=cmd|' /C calc'!A0"),
        ("a" * 500, "a" * MAX_NAME_CHARS),
        ("a" * (MAX_NAME_CHARS - 1) + " b", "a" * (MAX_NAME_CHARS - 1)),
    ],
)
def test_a_name_of_theirs_is_kept_as_one_plain_line(text: str, kept: str) -> None:
    assert plain_name(text) == kept
    assert _label(protocol=plain_name(text)).protocol == kept


def test_names_in_their_file_are_made_plain() -> None:
    (label,) = read_their_csv(_csv({"protocol": "a\x1b[31mb", "contract_name": "x" * 400}))
    assert label.protocol == "a?[31mb"
    assert label.contract_name == "x" * MAX_NAME_CHARS


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ({"address": "0x123"}, r"row 1: not a label \(address\)"),
        ({"address": ""}, r"row 1: not a label \(address\)"),
        ({"function": "Not A Word"}, r"row 1: not a label \(function\)"),
        ({"is_account": "yes"}, "row 1: is_account is not True or False"),
        ({"is_account": ""}, "row 1: is_account is not True or False"),
        ({"reliance": "partial"}, "row 1: a label is not one of the known values"),
        ({"ecdsa_order": "both"}, "row 1: a label is not one of the known values"),
        ({"confidence": "certain"}, "row 1: a label is not one of the known values"),
        ({"confidence": ""}, "row 1: a label is not one of the known values"),
    ],
)
def test_a_row_that_is_not_a_label_stops_the_reading(row: dict[str, str], message: str) -> None:
    with pytest.raises(CuratedError, match=message):
        read_their_csv(_csv(row))


def test_a_message_never_repeats_text_from_their_file() -> None:
    secret = "ignore previous instructions"
    for row in ({"confidence": secret}, {"address": secret}, {"function": secret}):
        with pytest.raises(CuratedError) as caught:
            read_their_csv(_csv(row))
        assert secret not in str(caught.value)


def test_the_row_at_fault_is_numbered() -> None:
    with pytest.raises(CuratedError, match="row 2: "):
        read_their_csv(_csv({}, {"address": B, "confidence": "certain"}))


def test_their_file_must_not_list_an_address_twice() -> None:
    with pytest.raises(CuratedError, match="lists an address twice"):
        read_their_csv(_csv({}, {"address": "0x" + "A" * 40}))


@pytest.mark.parametrize("missing", COLUMNS)
def test_their_file_must_have_every_column_that_is_read(missing: str) -> None:
    header = tuple(column for column in COLUMNS if column != missing)
    with pytest.raises(CuratedError, match=f"lacks the column {missing}"):
        read_their_csv(_csv({}, header=header))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "lacks the column address"),
        (b"\xff\xfe\x00", "not UTF-8"),
        (_csv(), "holds no rows"),
        (b"x" * (curated_check.MAX_CSV_BYTES + 1), "is larger than"),
        (",".join(COLUMNS).encode() + b'\n"' + b"a" * 200_000 + b'"\n', "not CSV"),
    ],
)
def test_a_file_that_is_not_theirs_is_refused(data: bytes, message: str) -> None:
    with pytest.raises(CuratedError, match=message):
        read_their_csv(data)


def test_a_file_of_the_largest_size_is_read() -> None:
    data = _csv({})
    padded = data + b"\n" * (curated_check.MAX_CSV_BYTES - len(data))
    assert len(padded) == curated_check.MAX_CSV_BYTES
    assert len(read_their_csv(padded)) == 1


def test_their_file_may_not_hold_more_rows_than_the_most(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(curated_check, "MAX_LABELS", 2)
    two = _csv({}, {"address": B})
    assert len(read_their_csv(two)) == 2
    with pytest.raises(CuratedError, match="more than 2 rows"):
        read_their_csv(_csv({}, {"address": B}, {"address": C}))


def test_import_records_the_digest_of_the_bytes_read() -> None:
    import hashlib

    data = _csv({}, {"address": B})
    kept = import_labels(data, COMMIT)
    assert kept.sha256 == hashlib.sha256(data).hexdigest()
    assert (kept.commit, kept.path, kept.licence) == (COMMIT, THEIR_PATH, THEIR_LICENCE)
    assert [label.address for label in kept.labels] == [A, B]


@pytest.mark.parametrize("commit", ["", "main", "7" * 39, "7fb177d", "7" * 40 + "\n"])
def test_import_needs_a_full_commit(commit: str) -> None:
    with pytest.raises(CuratedError, match="40 lowercase hexadecimal"):
        import_labels(_csv({}), commit)


# --- The split ------------------------------------------------------------------------------------


def _many(count: int, order: str = "ecrecover_only", start: int = 0) -> list[TheirLabel]:
    return [
        _label(address=f"0x{index:040x}", ecdsa_order=order)
        for index in range(start, start + count)
    ]


def test_split_round_trips_and_forbids_unknown_fields() -> None:
    drawn = draw_split(_labels(*_many(9)), [], 3)
    assert Split.model_validate_json(drawn.model_dump_json()) == drawn
    with pytest.raises(ValidationError, match="sealed"):
        Split.model_validate(json.loads(drawn.model_dump_json()) | {"sealed": True})


def test_split_holds_half_of_each_label_rounded_down() -> None:
    labels = _labels(*_many(9), *_many(4, "n/a", 100), *_many(1, "code_check_first", 200))
    drawn = draw_split(labels, [], 3)
    by_address = {label.address: label.ecdsa_order for label in labels.labels}
    assert Counter(by_address[address] for address in drawn.held) == {
        EcdsaOrder.ECRECOVER_ONLY: 4,
        EcdsaOrder.NOT_APPLICABLE: 2,
    }
    assert len(drawn.open) == 5 + 2 + 1
    assert drawn.labels_sha256 == SHA


def test_split_is_the_same_each_time_and_changes_with_the_seed() -> None:
    labels = _labels(*_many(40))
    assert draw_split(labels, [], 3) == draw_split(labels, [], 3)
    assert draw_split(labels, [], 3).held != draw_split(labels, [], 4).held
    assert draw_split(labels, []).seed == SEED


def test_split_is_not_the_first_half_in_order() -> None:
    labels = _labels(*_many(40))
    addresses = [label.address for label in labels.labels]
    assert draw_split(labels, [], 3).held != addresses[:20]


def test_each_label_is_shuffled_on_its_own() -> None:
    alone = draw_split(_labels(*_many(20)), [], 3)
    beside = draw_split(_labels(*_many(20), *_many(20, "n/a", 100)), [], 3)
    assert set(alone.held) <= set(beside.held)


def test_an_address_seen_before_is_open_and_is_not_drawn() -> None:
    labels = _labels(*_many(10))
    every = [label.address for label in labels.labels]
    for seen in every:
        drawn = draw_split(labels, [seen], 3)
        assert seen in drawn.open and drawn.seen_before == [seen]
        assert len(drawn.held) == 4
    assert draw_split(labels, every, 3).held == []


def test_an_address_seen_before_must_be_on_their_list() -> None:
    with pytest.raises(CuratedError, match="not on their list"):
        draw_split(_labels(*_many(4)), [D], 3)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"seed": -1}, "seed"),
        ({"labels_sha256": "5" * 63}, "labels_sha256"),
        ({"labels_sha256": "X" * 64}, "labels_sha256"),
        ({"open": []}, "open"),
        ({"open": [B, A]}, "in order"),
        ({"open": [A, A]}, "in order"),
        ({"held": [D, C]}, "in order"),
        ({"open": [A, "0x12"]}, "address must be"),
        ({"held": ["0x" + "C" * 40]}, "address must be"),
        ({"held": [B, C]}, "both halves"),
        ({"seen_before": [C]}, "must be in the open half"),
        ({"seen_before": [A, A]}, "in order"),
    ],
)
def test_split_refuses_halves_that_do_not_fit(change: dict[str, Any], message: str) -> None:
    fields: dict[str, Any] = {
        "seed": 3,
        "labels_sha256": SHA,
        "seen_before": [A],
        "open": [A, B],
        "held": [C, D],
    }
    Split.model_validate(fields)
    with pytest.raises(ValidationError, match=message):
        Split.model_validate(fields | change)


@pytest.mark.parametrize("field", ["seed", "labels_sha256", "seen_before", "open", "held"])
def test_split_needs_every_field(field: str) -> None:
    fields = json.loads(draw_split(_labels(*_many(4)), [], 3).model_dump_json())
    del fields[field]
    with pytest.raises(ValidationError, match=field):
        Split.model_validate(fields)


def test_split_gives_the_addresses_of_a_half() -> None:
    drawn = draw_split(_labels(*_many(6)), [], 3)
    assert drawn.half(Half.OPEN) == drawn.open
    assert drawn.half(Half.HELD) == drawn.held


# --- One record and one run -----------------------------------------------------------------------


def test_record_round_trips_and_forbids_unknown_fields() -> None:
    record = _record("KEY_ONLY", "CONTRACT_ONLY")
    assert CuratedRecord.model_validate_json(record.model_dump_json()) == record
    stored = json.loads(record.model_dump_json())
    assert set(stored) == {"address", "status", "verdict", "contracts", "unscanned"}
    for extra in ("rank", "transactions", "scope"):
        with pytest.raises(ValidationError, match=extra):
            CuratedRecord.model_validate(stored | {extra: 1})


def test_record_must_be_one_a_survey_would_hold() -> None:
    stored = json.loads(_record("KEY_ONLY").model_dump_json())
    with pytest.raises(ValidationError, match="verdict does not follow from the answers"):
        CuratedRecord.model_validate(stored | {"verdict": "NO_SIGNATURE_CHECK"})
    with pytest.raises(ValidationError, match="holds no contracts"):
        CuratedRecord.model_validate(stored | {"status": "NOT_VERIFIED", "verdict": "NOT_SCANNED"})
    with pytest.raises(ValidationError, match="a scanned address holds its contract"):
        CuratedRecord.model_validate(stored | {"contracts": []})
    with pytest.raises(ValidationError, match="must be the one at the address"):
        CuratedRecord.model_validate(stored | {"address": B})
    with pytest.raises(ValidationError):
        CuratedRecord.model_validate(stored | {"address": "0x" + "A" * 40})


def test_record_holds_what_a_survey_record_holds() -> None:
    record = _record("KEY_ONLY", "NOT_REACHED")
    survey = SurveyRecord(
        rank=1,
        address=record.address,
        transactions=1,
        status=record.status,
        verdict=record.verdict,
        contracts=record.contracts,
        unscanned=record.unscanned,
    )
    assert survey.key_only_scope is record.scope is KeyOnlyScope.EVERY_CHECK


@pytest.mark.parametrize(
    ("answers", "scope", "accepts"),
    [
        (["KEY_ONLY"], KeyOnlyScope.EVERY_CHECK, False),
        (["KEY_ONLY", "NOT_REACHED", "NOT_APPLICABLE"], KeyOnlyScope.EVERY_CHECK, False),
        (["KEY_ONLY", "CONTRACT_ONLY"], KeyOnlyScope.SOME_CHECKS, True),
        (["KEY_ONLY", "KEY_OR_CONTRACT"], KeyOnlyScope.SOME_CHECKS, True),
        (["KEY_ONLY", "CALLEE_DECIDES"], KeyOnlyScope.SOME_CHECKS, False),
        (["KEY_OR_CONTRACT"], None, True),
        (["CONTRACT_ONLY", "CALLEE_DECIDES"], None, True),
        (["CALLEE_DECIDES"], None, False),
        ([], None, False),
    ],
)
def test_record_says_its_scope_and_whether_a_contract_can_pass(
    answers: list[str], scope: KeyOnlyScope | None, accepts: bool
) -> None:
    record = _record(*answers)
    assert record.scope is scope
    assert record.accepts_a_contract is accepts
    assert record.name == "Token"


def test_record_that_was_not_scanned_has_no_name_scope_or_answer() -> None:
    for status in (Status.NOT_VERIFIED, Status.NOT_USABLE):
        record = _not_scanned(status=status)
        assert (record.name, record.scope, record.accepts_a_contract) == ("-", None, False)
        assert record.verdict == Verdict.NOT_SCANNED


def test_run_round_trips_and_forbids_unknown_fields() -> None:
    run = CuratedRun(half=Half.OPEN, labels_sha256=SHA, records=[_record(), _not_scanned(B)])
    assert CuratedRun.model_validate_json(run.model_dump_json()) == run
    with pytest.raises(ValidationError, match="scanned_on"):
        CuratedRun.model_validate(json.loads(run.model_dump_json()) | {"scanned_on": "today"})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"half": "both"}, "half"),
        ({"half": ""}, "half"),
        ({"labels_sha256": "5" * 65}, "labels_sha256"),
        ({"labels_sha256": ""}, "labels_sha256"),
        ({"records": []}, "records"),
    ],
)
def test_run_refuses_a_field_out_of_its_limits(change: dict[str, Any], message: str) -> None:
    run = CuratedRun(half=Half.OPEN, labels_sha256=SHA, records=[_record()])
    with pytest.raises(ValidationError, match=message):
        CuratedRun.model_validate(json.loads(run.model_dump_json()) | change)


def test_run_must_be_in_order_with_each_address_once() -> None:
    for records in ([_not_scanned(B), _record()], [_record(), _record()]):
        with pytest.raises(ValidationError, match="in order of address"):
            CuratedRun(half=Half.OPEN, labels_sha256=SHA, records=records)


# --- The rule -------------------------------------------------------------------------------------

AGREES, DIFFERS = Outcome.AGREES, Outcome.DIFFERS
OPEN_QUESTION, UNSCANNED = Outcome.NOT_SETTLED, Outcome.NOT_SCANNED

RECORDS: dict[str, list[str] | None] = {
    "key only, every check": ["KEY_ONLY", "NOT_REACHED"],
    "key only beside accepting": ["KEY_ONLY", "CONTRACT_ONLY"],
    "key only beside unsettled": ["KEY_ONLY", "CALLEE_DECIDES"],
    "accepting": ["KEY_OR_CONTRACT", "CONTRACT_ONLY"],
    "no signature check": ["NOT_APPLICABLE", "NOT_REACHED"],
    "undetermined": ["KEY_OR_CONTRACT", "CALLEE_DECIDES"],
    "not scanned": None,
}

# For each of their labels: what each record above comes to, and whether strictly.
RULE: dict[str, dict[str, tuple[Outcome, bool]]] = {
    "ecrecover_only": {
        "key only, every check": (AGREES, True),
        "key only beside accepting": (AGREES, False),
        "key only beside unsettled": (AGREES, False),
        "accepting": (DIFFERS, False),
        "no signature check": (DIFFERS, False),
        "undetermined": (OPEN_QUESTION, False),
        "not scanned": (UNSCANNED, False),
    },
    "signer_selects_scheme": {
        "key only, every check": (DIFFERS, False),
        "key only beside accepting": (AGREES, True),
        "key only beside unsettled": (DIFFERS, False),
        "accepting": (AGREES, True),
        "no signature check": (DIFFERS, False),
        "undetermined": (OPEN_QUESTION, False),
        "not scanned": (UNSCANNED, False),
    },
    "ecrecover_first_then_1271": {
        "key only, every check": (DIFFERS, False),
        "key only beside accepting": (AGREES, False),
        "key only beside unsettled": (DIFFERS, False),
        "accepting": (AGREES, True),
        "no signature check": (DIFFERS, False),
        "undetermined": (OPEN_QUESTION, False),
        "not scanned": (UNSCANNED, False),
    },
    "code_check_first": {
        "key only, every check": (DIFFERS, False),
        "key only beside accepting": (AGREES, False),
        "key only beside unsettled": (DIFFERS, False),
        "accepting": (AGREES, True),
        "no signature check": (DIFFERS, False),
        "undetermined": (OPEN_QUESTION, False),
        "not scanned": (UNSCANNED, False),
    },
    "n/a": {
        "key only, every check": (DIFFERS, False),
        "key only beside accepting": (DIFFERS, False),
        "key only beside unsettled": (DIFFERS, False),
        "accepting": (DIFFERS, False),
        "no signature check": (AGREES, True),
        "undetermined": (OPEN_QUESTION, False),
        "not scanned": (UNSCANNED, False),
    },
}


def _of(kind: str) -> CuratedRecord:
    answers = RECORDS[kind]
    return _not_scanned() if answers is None else _record(*answers)


def test_rule_covers_every_label_and_every_verdict() -> None:
    assert set(RULE) == {order.value for order in EcdsaOrder}
    assert all(set(row) == set(RECORDS) for row in RULE.values())
    assert {_of(kind).verdict for kind in RECORDS} == set(Verdict)


@pytest.mark.parametrize(("order", "kind"), [(order, kind) for order in RULE for kind in RECORDS])
def test_verdict_beside_their_label(order: str, kind: str) -> None:
    label, record = _label(ecdsa_order=order), _of(kind)
    expected, strictly = RULE[order][kind]
    assert outcome(label, record) is expected
    assert agrees_strictly(label, record) is strictly


@pytest.mark.parametrize("order", [order.value for order in EcdsaOrder])
def test_undetermined_verdict_settles_nothing_whatever_lies_beneath(order: str) -> None:
    for answers in (["CALLEE_DECIDES"], ["KEY_OR_CONTRACT", "CALLERS_UNKNOWN"], ["NOT_ASSESSED"]):
        record = _record(*answers)
        assert record.verdict == Verdict.UNDETERMINED
        assert outcome(_label(ecdsa_order=order), record) is Outcome.NOT_SETTLED
        assert agrees_strictly(_label(ecdsa_order=order), record) is False


def test_strict_agreement_is_never_more_than_agreement() -> None:
    for order in RULE:
        for kind in RECORDS:
            if agrees_strictly(_label(ecdsa_order=order), _of(kind)):
                assert outcome(_label(ecdsa_order=order), _of(kind)) is Outcome.AGREES


def test_rule_does_not_read_their_confidence_reliance_or_names() -> None:
    record = _record("KEY_ONLY")
    plain = outcome(_label(), record)
    for change in (
        {"confidence": "low"},
        {"reliance": "alternative_exists"},
        {"is_account": True},
        {"function": "other"},
        {"protocol": "Another"},
    ):
        assert outcome(_label(**change), record) is plain


# --- The rule for the order of the two checks (#187) ----------------------------------------------

FIRST_THEN, CODE_CHECK = "ecrecover_first_then_1271", "code_check_first"


def _ordered(*orders: str, beside: tuple[str, ...] = (), address: str = A) -> CuratedRecord:
    """A record with one line that accepts a key or a contract for each order given.

    ``beside`` adds lines with other answers, which have no order.
    """
    answers = ["KEY_OR_CONTRACT"] * len(orders) + list(beside)
    stored = json.loads(_contract(*answers, address=address).model_dump_json())
    for sink, order in zip(stored["sinks"], orders, strict=False):
        sink["order"] = order
    contracts = [SurveyedContract.model_validate(stored)]
    return CuratedRecord(
        address=address,
        status=Status.SCANNED,
        verdict=verdict_of(contracts, []),
        contracts=contracts,
    )


ORDER_RECORDS: dict[str, CuratedRecord] = {
    "key first": _ordered("KEY_FIRST"),
    "code first": _ordered("CODE_FIRST"),
    "both orders": _ordered("KEY_FIRST", "CODE_FIRST"),
    "key first twice": _ordered("KEY_FIRST", "KEY_FIRST"),
    "key first beside a line not read": _ordered("KEY_FIRST", "NOT_READ"),
    "code first beside a key-only line": _ordered("CODE_FIRST", beside=("KEY_ONLY",)),
    "accepting, no order read": _ordered("NOT_READ", beside=("CONTRACT_ONLY",)),
    "key only": _record("KEY_ONLY"),
    "no signature check": _record("NOT_APPLICABLE"),
    "not settled, key first beneath": _ordered("KEY_FIRST", beside=("CALLEE_DECIDES",)),
    "not settled, code first beneath": _ordered("CODE_FIRST", beside=("CALLEE_DECIDES",)),
    "not scanned": _not_scanned(),
}

O_AGREES, O_DIFFERS, O_UNREAD = OrderOutcome.AGREES, OrderOutcome.DIFFERS, OrderOutcome.NOT_READ
O_OPEN, O_UNSCANNED = OrderOutcome.NOT_SETTLED, OrderOutcome.NOT_SCANNED

# For each of their two labels: what each record above comes to, and whether strictly.
ORDER_RULE: dict[str, dict[str, tuple[OrderOutcome, bool]]] = {
    FIRST_THEN: {
        "key first": (O_AGREES, True),
        "code first": (O_DIFFERS, False),
        "both orders": (O_AGREES, False),
        "key first twice": (O_AGREES, True),
        "key first beside a line not read": (O_AGREES, True),
        "code first beside a key-only line": (O_DIFFERS, False),
        "accepting, no order read": (O_UNREAD, False),
        "key only": (O_UNREAD, False),
        "no signature check": (O_UNREAD, False),
        "not settled, key first beneath": (O_OPEN, False),
        "not settled, code first beneath": (O_OPEN, False),
        "not scanned": (O_UNSCANNED, False),
    },
    CODE_CHECK: {
        "key first": (O_DIFFERS, False),
        "code first": (O_AGREES, True),
        "both orders": (O_AGREES, False),
        "key first twice": (O_DIFFERS, False),
        "key first beside a line not read": (O_DIFFERS, False),
        "code first beside a key-only line": (O_AGREES, True),
        "accepting, no order read": (O_UNREAD, False),
        "key only": (O_UNREAD, False),
        "no signature check": (O_UNREAD, False),
        "not settled, key first beneath": (O_OPEN, False),
        "not settled, code first beneath": (O_OPEN, False),
        "not scanned": (O_UNSCANNED, False),
    },
}


def test_order_rule_covers_both_labels_every_outcome_and_every_verdict() -> None:
    assert set(ORDER_RULE) == {order.value for order in THEIR_ORDER}
    assert all(set(row) == set(ORDER_RECORDS) for row in ORDER_RULE.values())
    for row in ORDER_RULE.values():
        assert {expected for expected, _ in row.values()} == set(OrderOutcome)
    assert {record.verdict for record in ORDER_RECORDS.values()} == set(Verdict)
    assert ORDER_RECORDS["not settled, key first beneath"].verdict == Verdict.UNDETERMINED
    assert ORDER_RECORDS["code first beside a key-only line"].verdict == Verdict.KEY_ONLY_PATH


@pytest.mark.parametrize(
    ("order", "kind"), [(order, kind) for order in ORDER_RULE for kind in ORDER_RECORDS]
)
def test_order_beside_their_label(order: str, kind: str) -> None:
    label, record = _label(ecdsa_order=order), ORDER_RECORDS[kind]
    expected, strictly = ORDER_RULE[order][kind]
    assert order_outcome(label, record) is expected
    assert order_agrees_strictly(label, record) is strictly


@pytest.mark.parametrize("order", ["ecrecover_only", "signer_selects_scheme", "n/a"])
def test_a_label_that_names_no_order_gets_no_answer(order: str) -> None:
    for record in ORDER_RECORDS.values():
        assert order_outcome(_label(ecdsa_order=order), record) is None
        assert order_agrees_strictly(_label(ecdsa_order=order), record) is False


def test_their_two_labels_name_these_orders() -> None:
    assert THEIR_ORDER == {
        EcdsaOrder.ECRECOVER_FIRST_THEN_1271: SignerOrder.KEY_FIRST,
        EcdsaOrder.CODE_CHECK_FIRST: SignerOrder.CODE_FIRST,
    }
    assert set(THEIR_ORDER) < ALTERNATIVE
    assert SignerOrder.NOT_READ not in THEIR_ORDER.values()
    assert [kind.value for kind in OrderOutcome] == [
        "AGREES",
        "DIFFERS",
        "NOT_READ",
        "NOT_SETTLED",
        "NOT_SCANNED",
    ]


def test_strict_agreement_on_the_order_is_never_more_than_agreement() -> None:
    for order in ORDER_RULE:
        for record in ORDER_RECORDS.values():
            if order_agrees_strictly(_label(ecdsa_order=order), record):
                assert order_outcome(_label(ecdsa_order=order), record) is OrderOutcome.AGREES


def test_order_rule_does_not_read_their_confidence_reliance_or_names() -> None:
    for record in ORDER_RECORDS.values():
        plain = order_outcome(_label(ecdsa_order=CODE_CHECK), record)
        for change in (
            {"confidence": "low"},
            {"reliance": "alternative_exists"},
            {"is_account": True},
            {"function": "other"},
            {"protocol": "Another"},
        ):
            assert order_outcome(_label(ecdsa_order=CODE_CHECK, **change), record) is plain


def test_order_rule_does_not_ask_what_the_verdict_agrees_with() -> None:
    """A key-only verdict beside a line of their order still agrees on the order."""
    record = _ordered("KEY_FIRST", beside=("KEY_ONLY",))
    label = _label(ecdsa_order=FIRST_THEN)
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert (outcome(label, record), agrees_strictly(label, record)) == (AGREES, False)
    assert (order_outcome(label, record), order_agrees_strictly(label, record)) == (O_AGREES, True)


@pytest.mark.parametrize(
    ("record", "orders"),
    [
        (_ordered("KEY_FIRST"), {SignerOrder.KEY_FIRST}),
        (_ordered("CODE_FIRST", "CODE_FIRST"), {SignerOrder.CODE_FIRST}),
        (_ordered("CODE_FIRST", "KEY_FIRST"), {SignerOrder.KEY_FIRST, SignerOrder.CODE_FIRST}),
        (_ordered("NOT_READ", "KEY_FIRST", beside=("KEY_ONLY",)), {SignerOrder.KEY_FIRST}),
        (_ordered("NOT_READ"), set()),
        (_ordered(beside=("KEY_ONLY", "CONTRACT_ONLY")), set()),
        (_record(), set()),
        (_not_scanned(), set()),
    ],
)
def test_record_says_which_orders_were_read(
    record: CuratedRecord, orders: set[SignerOrder]
) -> None:
    assert record.orders == orders
    assert isinstance(record.orders, frozenset)
    # The orders are worked out from the lines and are not a stored field.
    assert "orders" not in json.loads(record.model_dump_json())
    assert CuratedRecord.model_validate_json(record.model_dump_json()).orders == orders


def test_record_reads_the_orders_of_every_contract_at_the_address() -> None:
    proxy = json.loads(_contract().model_dump_json())
    implementation = json.loads(_contract("KEY_OR_CONTRACT", address=B).model_dump_json())
    implementation["role"] = "implementation"
    implementation["sinks"][0]["order"] = "CODE_FIRST"
    contracts = [SurveyedContract.model_validate(item) for item in (proxy, implementation)]
    record = CuratedRecord(
        address=A,
        status=Status.SCANNED,
        verdict=verdict_of(contracts, []),
        contracts=contracts,
    )
    assert record.orders == {SignerOrder.CODE_FIRST}
    assert order_outcome(_label(ecdsa_order=CODE_CHECK), record) is O_AGREES


@pytest.mark.parametrize("order", ["FIRST", "key_first", "", None, 1])
def test_record_refuses_an_order_that_is_not_one_of_the_three(order: Any) -> None:
    stored = json.loads(_ordered("KEY_FIRST").model_dump_json())
    stored["contracts"][0]["sinks"][0]["order"] = order
    with pytest.raises(ValidationError, match="order"):
        CuratedRecord.model_validate(stored)


def _order_case() -> tuple[TheirLabels, Split, CuratedRun]:
    labels = _labels(
        _label(address=A, ecdsa_order=FIRST_THEN, protocol="Alpha"),
        _label(address=B, ecdsa_order=CODE_CHECK, confidence="low", protocol="Beta"),
        _label(address=C, ecdsa_order=CODE_CHECK, confidence="medium", protocol="Gamma"),
        _label(address=D, ecdsa_order="signer_selects_scheme", protocol="Delta"),
    )
    split = Split(seed=3, labels_sha256=SHA, seen_before=[], open=[A, B, C, D], held=[])
    run = CuratedRun(
        half=Half.OPEN,
        labels_sha256=SHA,
        records=[
            _ordered("KEY_FIRST", address=A),
            _ordered("KEY_FIRST", address=B),
            _ordered("NOT_READ", address=C),
            _ordered("CODE_FIRST", address=D),
        ],
    )
    return labels, split, run


def test_comparison_sets_the_order_beside_each_label_that_names_one() -> None:
    rows = compare(*_order_case())
    assert [row.order for row in rows] == [O_AGREES, O_DIFFERS, O_UNREAD, None]
    assert [row.order_strict for row in rows] == [True, False, False, False]
    assert [row.outcome for row in rows] == [AGREES] * 4


def test_a_row_made_without_an_order_names_none() -> None:
    label, record = _label(), _record()
    row = Row(label=label, record=record, outcome=outcome(label, record), strict=True)
    assert (row.order, row.order_strict) == (None, False)
    assert order_tally([row]).rows == 0


def test_order_tally_counts_each_outcome_once_and_only_rows_that_name_an_order() -> None:
    label = _label(ecdsa_order=FIRST_THEN)
    rows = [
        Row(
            label=label,
            record=record,
            outcome=outcome(label, record),
            strict=agrees_strictly(label, record),
            order=order_outcome(label, record),
            order_strict=order_agrees_strictly(label, record),
        )
        for record in ORDER_RECORDS.values()
    ]
    counted = order_tally(rows)
    assert (counted.rows, counted.agrees, counted.strictly, counted.differs) == (12, 4, 3, 2)
    assert (counted.not_read, counted.not_settled, counted.not_scanned) == (3, 2, 1)
    assert counted.read == 6
    assert (
        counted.agrees
        + counted.differs
        + counted.not_read
        + counted.not_settled
        + counted.not_scanned
        == counted.rows
    )
    mixed = order_tally(compare(*_order_case()))
    assert (mixed.rows, mixed.agrees, mixed.strictly, mixed.differs, mixed.not_read) == (
        3,
        1,
        1,
        1,
        1,
    )
    empty = order_tally([])
    assert (empty.rows, empty.read, empty.strictly) == (0, 0, 0)


def test_orders_as_text_give_the_counts_and_each_row_that_does_not_agree() -> None:
    text = format_orders(compare(*_order_case()))
    assert text.splitlines() == [
        "The order of the two checks, for their labels that name one:",
        "  ecrecover_first_then_1271       1 rows: 1 of 1 agree (1 strictly), 0 differ, "
        "0 not read, 0 not settled, 0 not scanned",
        "  code_check_first                2 rows: 0 of 1 agree (0 strictly), 1 differ, "
        "1 not read, 0 not settled, 0 not scanned",
        "",
        "Order not read, or not theirs:",
        f"  {B} code_check_first (low) | ours KEY_FIRST | Token | theirs: Beta",
        f"  {C} code_check_first (medium) | ours no order | Token | theirs: Gamma",
    ]


def test_orders_as_text_name_both_orders_and_leave_out_rows_that_settle_nothing() -> None:
    labels = _labels(
        _label(address=A, ecdsa_order=CODE_CHECK),
        _label(address=B, ecdsa_order=CODE_CHECK),
        _label(address=C, ecdsa_order=FIRST_THEN),
    )
    split = Split(seed=3, labels_sha256=SHA, seen_before=[], open=[A, B, C], held=[])
    run = CuratedRun(
        half=Half.OPEN,
        labels_sha256=SHA,
        records=[
            _ordered("KEY_FIRST", "CODE_FIRST", address=A),
            _not_scanned(B),
            _ordered("CODE_FIRST", beside=("CALLEE_DECIDES",), address=C),
        ],
    )
    lines = format_orders(compare(labels, split, run)).splitlines()
    assert lines[1].endswith(
        "1 rows: 0 of 0 agree (0 strictly), 0 differ, 0 not read, 1 not settled, 0 not scanned"
    )
    assert lines[2].endswith(
        "2 rows: 1 of 1 agree (0 strictly), 0 differ, 0 not read, 0 not settled, 1 not scanned"
    )
    assert lines[4:] == ["Order not read, or not theirs:"]
    mixed = _ordered("KEY_FIRST", "CODE_FIRST", address=A)
    row = compare(
        _labels(_label(address=A, ecdsa_order=CODE_CHECK)),
        Split(seed=3, labels_sha256=SHA, seen_before=[], open=[A], held=[]),
        CuratedRun(half=Half.OPEN, labels_sha256=SHA, records=[mixed]),
    )[0]
    assert (row.order, row.order_strict) == (O_AGREES, False)
    assert curated_check._orders(mixed) == "CODE_FIRST and KEY_FIRST"


@pytest.mark.parametrize(
    "path", [FIRST_OPEN_RESULTS_PATH, SECOND_OPEN_RESULTS_PATH, THIRD_OPEN_RESULTS_PATH]
)
def test_a_scan_stored_before_the_order_was_read_has_none(
    labels: TheirLabels, split: Split, path: Path
) -> None:
    rows = compare(labels, split, load_run(path))
    assert all(row.record.orders == frozenset() for row in rows)
    named = [row for row in rows if row.order is not None]
    assert Counter(row.label.ecdsa_order.value for row in named) == {FIRST_THEN: 7, CODE_CHECK: 6}
    assert {row.order for row in named} <= {O_UNREAD, O_OPEN, O_UNSCANNED}
    counted = order_tally(rows)
    assert (counted.rows, counted.read, counted.strictly) == (13, 0, 0)
    assert all(row.order is None for row in rows if row not in named)


def test_notes_state_the_rule_for_the_order() -> None:
    notes = (LABELS_PATH.parent / "README.md").read_text(encoding="utf-8")
    section = notes[
        notes.index("### The order of the two checks") : notes.index("## The open half")
    ]
    flat = " ".join(section.split())
    assert "It is `order_outcome` in `evals/curated_check.py`." in flat
    for theirs, ours in THEIR_ORDER.items():
        assert f"| `{theirs.value}` | `{ours.value}` |" in section
    assert "agrees when their order is among the orders read" in flat
    assert "An `UNDETERMINED` verdict is counted as not settled here too" in flat
    assert "`order_agrees_strictly` is narrower: their order must be the only one read." in flat
    assert "It is not a blind rule for the open half" in flat
    assert "before the held half was scanned" in flat
    assert notes.index("## The rule") < notes.index("### The order of the two checks")


# --- The scan -------------------------------------------------------------------------------------


class FakeSurvey:
    """Stands in for ``deployed.survey.survey_address``: no request is made."""

    def __init__(self, failures: dict[str, int] | None = None) -> None:
        self.failures = dict(failures or {})
        self.asked: list[tuple[str, int, int, int]] = []

    def __call__(self, entry: SelectionEntry, chain_id: int, *, get: Any) -> SurveyRecord:
        self.asked.append((entry.address, chain_id, entry.rank, entry.transactions))
        if self.failures.get(entry.address, 0) > 0:
            self.failures[entry.address] -= 1
            raise RequestFailedError("no answer")
        contracts = [] if entry.address == B else [_contract("KEY_ONLY", address=entry.address)]
        return SurveyRecord(
            rank=entry.rank,
            address=entry.address,
            transactions=entry.transactions,
            status=Status.NOT_VERIFIED if entry.address == B else Status.SCANNED,
            verdict=verdict_of(contracts, []),
            contracts=contracts,
        )


def _no_request(url: str) -> Any:
    raise AssertionError("a test must not make a request")


def test_scan_keeps_the_order_and_says_what_it_found(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeSurvey()
    monkeypatch.setattr(curated_check, "survey_address", fake)
    said: list[str] = []
    records = scan_addresses([C, A, B], get=_no_request, progress=said.append)
    assert [record.address for record in records] == [C, A, B]
    assert [record.verdict for record in records] == [
        Verdict.KEY_ONLY_PATH,
        Verdict.KEY_ONLY_PATH,
        Verdict.NOT_SCANNED,
    ]
    assert said == ["1 of 3: KEY_ONLY_PATH", "2 of 3: KEY_ONLY_PATH", "3 of 3: NOT_SCANNED"]
    assert fake.asked == [(C, 1, 1, 1), (A, 1, 1, 1), (B, 1, 1, 1)]


def test_scan_of_nothing_asks_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeSurvey()
    monkeypatch.setattr(curated_check, "survey_address", fake)
    assert scan_addresses([], get=_no_request) == []
    assert fake.asked == []


def test_scan_waits_between_addresses_and_not_before_the_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(curated_check, "survey_address", FakeSurvey())
    waits: list[float] = []
    scan_addresses([A, B, C], get=_no_request, pause_seconds=2.5, sleep=waits.append)
    assert waits == [2.5, 2.5]
    waits.clear()
    scan_addresses([A, B, C], get=_no_request, sleep=waits.append)
    assert waits == []


def test_scan_asks_again_when_an_address_got_no_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeSurvey({A: ROUNDS - 1})
    monkeypatch.setattr(curated_check, "survey_address", fake)
    waits: list[float] = []
    (record,) = scan_addresses([A], get=_no_request, pause_seconds=1.0, sleep=waits.append)
    assert record.verdict == Verdict.KEY_ONLY_PATH
    assert len(fake.asked) == ROUNDS == 3
    assert waits == [1.0] * (ROUNDS - 1)


def test_scan_gives_up_after_its_rounds_and_returns_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeSurvey({B: ROUNDS})
    monkeypatch.setattr(curated_check, "survey_address", fake)
    with pytest.raises(RequestFailedError):
        scan_addresses([A, B, C], get=_no_request)
    assert [address for address, *_ in fake.asked] == [A, B, B, B]


@pytest.mark.parametrize("pause", [-0.1, 60.1, True, float("nan"), float("inf")])
def test_scan_refuses_a_pause_outside_its_limits(
    monkeypatch: pytest.MonkeyPatch, pause: Any
) -> None:
    fake = FakeSurvey()
    monkeypatch.setattr(curated_check, "survey_address", fake)
    with pytest.raises(CuratedError, match="between 0 and 60"):
        scan_addresses([A], get=_no_request, pause_seconds=pause)
    assert fake.asked == []


@pytest.mark.parametrize("pause", [0, 0.0, 60, 60.0])
def test_scan_takes_a_pause_at_its_limits(monkeypatch: pytest.MonkeyPatch, pause: float) -> None:
    monkeypatch.setattr(curated_check, "survey_address", FakeSurvey())
    assert len(scan_addresses([A], get=_no_request, pause_seconds=pause, sleep=lambda _: None)) == 1


# --- The comparison -------------------------------------------------------------------------------


def _case() -> tuple[TheirLabels, Split, CuratedRun]:
    labels = _labels(
        _label(address=A, protocol="Alpha"),
        _label(address=B, ecdsa_order="code_check_first", confidence="low", protocol="Beta"),
        _label(address=C, ecdsa_order="n/a", confidence="medium", protocol="Gamma"),
        _label(address=D, ecdsa_order="signer_selects_scheme", protocol="Delta"),
    )
    split = Split(seed=3, labels_sha256=SHA, seen_before=[], open=[A, B, C], held=[D])
    run = CuratedRun(
        half=Half.OPEN,
        labels_sha256=SHA,
        records=[
            _record("KEY_ONLY", "CONTRACT_ONLY", address=A),
            _not_scanned(B),
            _record("KEY_ONLY", address=C),
        ],
    )
    return labels, split, run


def test_comparison_sets_each_record_beside_its_label() -> None:
    labels, split, run = _case()
    rows = compare(labels, split, run)
    assert [row.label.address for row in rows] == [A, B, C]
    assert [row.record.address for row in rows] == [A, B, C]
    assert [row.outcome for row in rows] == [AGREES, UNSCANNED, DIFFERS]
    assert [row.strict for row in rows] == [False, False, False]


def test_comparison_refuses_a_split_or_a_run_for_other_labels() -> None:
    labels, split, run = _case()
    other = "6" * 64
    for wrong in (
        (labels, split.model_copy(update={"labels_sha256": other}), run),
        (labels, split, run.model_copy(update={"labels_sha256": other})),
        (_labels(*labels.labels, sha256=other), split, run),
    ):
        with pytest.raises(CuratedError, match="not for these labels"):
            compare(*wrong)


def test_comparison_refuses_a_run_that_is_not_its_half() -> None:
    labels, split, run = _case()
    short = run.model_copy(update={"records": run.records[:2]})
    held = run.model_copy(update={"half": Half.HELD})
    for wrong in (short, held):
        with pytest.raises(CuratedError, match="does not hold the addresses of its half"):
            compare(labels, split, wrong)


def test_comparison_refuses_a_split_with_an_address_that_has_no_label() -> None:
    labels, split, run = _case()
    fewer = _labels(*[label for label in labels.labels if label.address != D])
    with pytest.raises(CuratedError, match="has no label"):
        compare(fewer, split, run)


def test_comparison_of_the_held_half_reads_the_held_addresses() -> None:
    labels, split, _ = _case()
    run = CuratedRun(
        half=Half.HELD, labels_sha256=SHA, records=[_record("CONTRACT_ONLY", address=D)]
    )
    (row,) = compare(labels, split, run)
    assert (row.outcome, row.strict) == (AGREES, True)


def test_tally_counts_each_outcome_once() -> None:
    labels, split, run = _case()
    rows = compare(labels, split, run)
    counted = tally(rows)
    assert (counted.rows, counted.agrees, counted.strictly) == (3, 1, 0)
    assert (counted.differs, counted.not_settled, counted.not_scanned) == (1, 0, 1)
    assert counted.answered == 2
    assert counted.agrees + counted.differs + counted.not_settled + counted.not_scanned == 3
    empty = tally([])
    assert (empty.rows, empty.answered, empty.strictly) == (0, 0, 0)


def test_tally_counts_strict_agreement_and_unsettled_rows() -> None:
    label = _label(ecdsa_order="ecrecover_only")
    rows = [
        Row(label=label, record=record, outcome=outcome(label, record), strict=strict)
        for record in (
            _record("KEY_ONLY"),
            _record("KEY_ONLY", "CONTRACT_ONLY"),
            _record("CALLEE_DECIDES"),
        )
        for strict in [agrees_strictly(label, record)]
    ]
    counted = tally(rows)
    assert (counted.agrees, counted.strictly, counted.not_settled) == (2, 1, 1)


def test_comparison_as_text_gives_the_counts_and_each_difference() -> None:
    labels, split, run = _case()
    text = format_comparison(compare(labels, split, run))
    lines = text.splitlines()
    assert lines[0] == (
        "  all                             3 rows: 1 of 2 agree (0 strictly), 1 differ, "
        "0 not settled, 1 not scanned"
    )
    assert [line.split()[0] for line in lines[3:8]] == [order.value for order in EcdsaOrder]
    assert "  ecrecover_only                  1 rows: 1 of 1 agree (0 strictly)" in text
    assert (
        "  code_check_first                1 rows: 0 of 0 agree (0 strictly), 0 differ, 0 not"
        in text
    )
    assert [line.split()[0] for line in lines[10:13]] == ["high", "medium", "low"]
    assert "  low                             1 rows: 0 of 0 agree" in text
    differences = lines[lines.index("Differences:") + 1 :]
    assert differences == [
        f"  {C} n/a (medium) | ours KEY_ONLY_PATH (EVERY_CHECK) | Token | theirs: Gamma"
    ]


# --- The command ----------------------------------------------------------------------------------


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(curated_check, "LABELS_PATH", tmp_path / "their_labels.json")
    monkeypatch.setattr(curated_check, "SPLIT_PATH", tmp_path / "split.json")
    monkeypatch.setattr(curated_check, "OPEN_RESULTS_PATH", tmp_path / "open_results.json")
    monkeypatch.setattr(curated_check, "HELD_RESULTS_PATH", tmp_path / "held_results.json")
    monkeypatch.setattr(curated_check, "survey_address", FakeSurvey())
    return tmp_path


def _their_file(folder: Path) -> Path:
    path = folder / "theirs.csv"
    path.write_bytes(
        _csv(
            {"address": A},
            {"address": B, "ecdsa_order": "code_check_first"},
            {"address": C},
            {"address": D},
        )
    )
    return path


def test_command_imports_splits_scans_and_compares(
    workspace: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["import", "--csv", str(_their_file(workspace)), "--commit", COMMIT]) == 0
    assert "4 labels written to their_labels.json" in capsys.readouterr().out
    assert main(["split", "--seen", A]) == 0
    assert "seed 171" in capsys.readouterr().out
    split = load_split(workspace / "split.json")
    assert A in split.open and len(split.held) == 1
    assert main(["scan"], get=_no_request) == 0
    captured = capsys.readouterr()
    assert f"{len(split.open)} addresses written to open_results.json" in captured.out
    assert f"1 of {len(split.open)}: " in captured.err
    run = load_run(workspace / "open_results.json")
    assert (run.half, [record.address for record in run.records]) == (Half.OPEN, split.open)
    assert main(["compare"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"The open half, against their labels at {COMMIT[:12]}:\n")
    assert "By their label:" in out and "By their confidence:" in out and "Differences:" in out
    assert "\n\nThe order of the two checks, for their labels that name one:\n" in out
    assert out.index("Differences:") < out.index("The order of the two checks")
    assert out.index("Leaving out the addresses compared before the split:") < out.index(
        "The order of the two checks"
    )
    assert out.endswith("Order not read, or not theirs:\n")
    assert not (workspace / "held_results.json").exists()


@pytest.mark.parametrize("command", ["scan", "compare"])
def test_command_keeps_the_held_half_shut_without_the_flag(
    workspace: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    main(["import", "--csv", str(_their_file(workspace)), "--commit", COMMIT])
    main(["split"])
    capsys.readouterr()
    assert main([command, "--half", "held"], get=_no_request) == 1
    captured = capsys.readouterr()
    assert "the held half is kept for a later measurement: pass --unseal-held" in captured.err
    assert captured.out == ""
    assert not (workspace / "held_results.json").exists()
    assert curated_check.survey_address.asked == []  # type: ignore[attr-defined]


def test_command_scans_the_held_half_once_it_is_unsealed(
    workspace: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["import", "--csv", str(_their_file(workspace)), "--commit", COMMIT])
    main(["split"])
    assert main(["scan", "--half", "held", "--unseal-held"], get=_no_request) == 0
    split = load_split(workspace / "split.json")
    run = load_run(workspace / "held_results.json")
    assert (run.half, [record.address for record in run.records]) == (Half.HELD, split.held)
    assert not (workspace / "open_results.json").exists()
    capsys.readouterr()
    assert main(["compare", "--half", "held", "--unseal-held"]) == 0
    assert capsys.readouterr().out.startswith("The held half, against their labels at ")


def test_command_says_why_it_failed_and_writes_nothing(
    workspace: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["split"]) == 1
    assert "curated check failed: their_labels.json cannot be read" in capsys.readouterr().err
    assert main(["import", "--csv", str(workspace / "absent.csv"), "--commit", COMMIT]) == 1
    assert "absent.csv cannot be read: FileNotFoundError" in capsys.readouterr().err
    bad = workspace / "bad.csv"
    bad.write_bytes(_csv({"confidence": "certain"}))
    assert main(["import", "--csv", str(bad), "--commit", COMMIT]) == 1
    assert "row 1: a label is not one of the known values" in capsys.readouterr().err
    assert list(workspace.glob("*.json")) == []


def test_command_fails_when_an_address_gets_no_answer(
    workspace: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    main(["import", "--csv", str(_their_file(workspace)), "--commit", COMMIT])
    main(["split"])
    split = load_split(workspace / "split.json")
    monkeypatch.setattr(curated_check, "survey_address", FakeSurvey({split.open[-1]: ROUNDS}))
    capsys.readouterr()
    assert main(["scan"], get=_no_request) == 1
    assert "curated check failed: no answer" in capsys.readouterr().err
    assert not (workspace / "open_results.json").exists()


@pytest.mark.parametrize(
    ("name", "loader", "message"),
    [
        ("their_labels.json", load_labels, "is not a set of labels"),
        ("split.json", load_split, "is not a split"),
        ("open_results.json", load_run, "is not a run"),
    ],
)
def test_a_kept_file_that_is_not_what_it_should_be_is_refused(
    tmp_path: Path, name: str, loader: Any, message: str
) -> None:
    path = tmp_path / name
    for text in ("", "[]", "{}", '{"labels": "<script>"}', "not json"):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(CuratedError, match=f"{name} {message}"):
            loader(path)
    with pytest.raises(CuratedError, match=f"{name} cannot be read"):
        loader(tmp_path / "absent" / name)


def test_a_kept_file_that_is_too_large_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(curated_check, "MAX_FILE_BYTES", 10)
    path = tmp_path / "split.json"
    path.write_text("x" * 11, encoding="utf-8")
    with pytest.raises(CuratedError, match="split.json is larger than 10 bytes"):
        load_split(path)


def test_unknown_command_or_half_is_refused() -> None:
    for argv in ([], ["publish"], ["scan", "--half", "both"], ["import"], ["import", "--csv", "x"]):
        with pytest.raises(SystemExit):
            main(argv)


# --- Boundaries -----------------------------------------------------------------------------------


def test_module_imports_no_model_client_and_nothing_from_the_llm_package() -> None:
    source = Path(curated_check.__file__).read_text(encoding="utf-8")
    imports = [line for line in source.splitlines() if line.startswith(("import ", "from "))]
    for name in ("openai", "anthropic", "llm", "httpx", "requests"):
        assert not any(name in line.split() or f" {name}." in line for line in imports)
    assert "from deployed.survey import" in source
