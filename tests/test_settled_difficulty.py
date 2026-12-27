"""Tests for the migration difficulty the scanner settles: by signer answer, and by kind of line."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from llm.classifier import (
    ClassificationPayload,
    classify_sink,
    map_matched_pattern_to_primitive,
    merge_sink_with_classification,
)
from llm.full_classifier import classify_sink_for_full_mode, is_ambiguous_finding
from llm.guarded_classifier import classify_sink_with_guardrails
from llm.investigation import investigate_sink, unclassified_finding
from scanner.signer_support import LABEL_KINDS, NO_ACCOUNT
from scanner.sink_scanner import scan_solidity_file
from schemas import audit_schema
from schemas.audit_schema import (
    SETTLED_DIFFICULTY,
    SETTLED_DIFFICULTY_REASONS,
    SETTLED_WITHOUT_SIGNER,
    SETTLED_WITHOUT_SIGNER_REASONS,
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
    settled_difficulty,
    settled_reason,
    settled_reasons,
    settles_without_signer,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN = REPO_ROOT / "evals" / "golden_dataset"

SETTLED = {
    SignerSupport.KEY_OR_CONTRACT: MigrationDifficulty.LOW,
    SignerSupport.CONTRACT_ONLY: MigrationDifficulty.LOW,
    SignerSupport.KEY_ONLY: MigrationDifficulty.HIGH,
    SignerSupport.CALLEE_DECIDES: MigrationDifficulty.HIGH,
    SignerSupport.CONTRACT_FIXED_LENGTH: MigrationDifficulty.HIGH,
    SignerSupport.CALLERS_UNKNOWN: MigrationDifficulty.UNKNOWN,
}
NOT_SETTLED = [
    SignerSupport.NOT_REACHED,
    SignerSupport.NOT_APPLICABLE,
    SignerSupport.NOT_ASSESSED,
]
# What the kind of line settles where the signer answer is that no signer is checked.
BY_KIND = {
    PrimitiveType.P256: MigrationDifficulty.MEDIUM,
    PrimitiveType.RSA: MigrationDifficulty.MEDIUM,
    PrimitiveType.BN254_PRECOMPILE: MigrationDifficulty.HIGH,
    PrimitiveType.BLS12_PRECOMPILE: MigrationDifficulty.HIGH,
    PrimitiveType.ECRECOVER: MigrationDifficulty.HIGH,
    PrimitiveType.MODEXP_PRECOMPILE: MigrationDifficulty.UNKNOWN,
}
NO_KIND_RULE = [kind for kind in PrimitiveType if kind not in BY_KIND]
# A label the scanner gives a line of a kind the rule by kind leaves out.
UNLISTED_PATTERN = "ECDSA."


class Scripted:
    """A client that answers from a list and records what it was asked."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.calls: list[tuple[str, str]] = []

    def complete(self, prompt: str, *, model: str) -> str:
        self.calls.append((model, prompt))
        if not self.answers:
            raise AssertionError("no answer left")
        return self.answers.pop(0)


def answer(usage: str = "AUTH_SIGNER_CHECK", difficulty: str = "MEDIUM") -> str:
    return json.dumps(
        {
            "usage_category": usage,
            "migration_difficulty": difficulty,
            "rationale": "A reason.",
            "migration_guidance": "A step.",
        }
    )


def sink_with(support: SignerSupport | None, pattern: str = "ecrecover") -> dict[str, object]:
    sink: dict[str, object] = {
        "file_path": "Auth.sol",
        "line_number": 3,
        "matched_pattern": pattern,
        "sink_line": "        return ecrecover(hash, v, r, s);",
        "context_window": "        return ecrecover(hash, v, r, s);",
    }
    if support is not None:
        sink["signer_support"] = support.value
        sink["signer_note"] = "A note."
    return sink


def golden_sink(name: str, line: int) -> dict[str, object]:
    for sink in scan_solidity_file(str(GOLDEN / name)):
        if int(sink["line_number"]) == line:
            return dict(sink)
    raise AssertionError(f"no finding at {name}:{line}")


def payload(difficulty: MigrationDifficulty) -> ClassificationPayload:
    return ClassificationPayload(
        usage_category=UsageCategory.AUTH_SIGNER_CHECK, migration_difficulty=difficulty
    )


def finding_with(
    support: SignerSupport,
    difficulty: MigrationDifficulty,
    usage: UsageCategory,
    primitive: PrimitiveType = PrimitiveType.ECRECOVER,
) -> CryptographicFinding:
    return CryptographicFinding(
        file_path="Auth.sol",
        line_number=1,
        primitive_type=primitive,
        usage_category=usage,
        migration_difficulty=difficulty,
        matched_pattern="ecrecover",
        sink_line="ecrecover",
        context_window="ecrecover",
        signer_support=support,
    )


# --- The rule ----------------------------------------------------------------------------


def test_every_signer_answer_is_settled_or_left_to_the_model() -> None:
    assert SETTLED_DIFFICULTY == SETTLED
    assert set(SETTLED) | set(NOT_SETTLED) == set(SignerSupport)
    assert not set(SETTLED) & set(NOT_SETTLED)


@pytest.mark.parametrize(("support", "difficulty"), list(SETTLED.items()))
def test_a_settling_answer_gives_its_difficulty(
    support: SignerSupport, difficulty: MigrationDifficulty
) -> None:
    assert settled_difficulty(support) is difficulty


@pytest.mark.parametrize("support", NOT_SETTLED)
def test_any_other_answer_settles_nothing(support: SignerSupport) -> None:
    assert settled_difficulty(support) is None


def test_the_signer_answer_never_settles_medium() -> None:
    """A signer answer says who has to move. MEDIUM is for a line where no account does."""
    assert MigrationDifficulty.MEDIUM not in SETTLED_DIFFICULTY.values()
    assert set(SETTLED_DIFFICULTY.values()) == {
        MigrationDifficulty.LOW,
        MigrationDifficulty.HIGH,
        MigrationDifficulty.UNKNOWN,
    }


# --- The rule by kind of line ------------------------------------------------------------


def test_the_kinds_settled_without_a_signer_are_these_six() -> None:
    assert SETTLED_WITHOUT_SIGNER == BY_KIND
    assert len(BY_KIND) == 6
    assert set(BY_KIND) | set(NO_KIND_RULE) == set(PrimitiveType)
    # No line that checks no signer is LOW: nothing here is known to need no change.
    assert MigrationDifficulty.LOW not in SETTLED_WITHOUT_SIGNER.values()
    assert Counter(SETTLED_WITHOUT_SIGNER.values()) == {
        MigrationDifficulty.MEDIUM: 2,
        MigrationDifficulty.HIGH: 3,
        MigrationDifficulty.UNKNOWN: 1,
    }


@pytest.mark.parametrize(("kind", "difficulty"), list(BY_KIND.items()))
def test_a_line_that_checks_no_signer_is_settled_by_its_kind(
    kind: PrimitiveType, difficulty: MigrationDifficulty
) -> None:
    assert settles_without_signer(SignerSupport.NOT_APPLICABLE, kind) is True
    assert settled_difficulty(SignerSupport.NOT_APPLICABLE, kind) is difficulty
    assert (
        settled_reason(SignerSupport.NOT_APPLICABLE, kind) == SETTLED_WITHOUT_SIGNER_REASONS[kind]
    )


@pytest.mark.parametrize("kind", NO_KIND_RULE)
def test_a_kind_that_is_not_listed_settles_nothing(kind: PrimitiveType) -> None:
    assert settles_without_signer(SignerSupport.NOT_APPLICABLE, kind) is False
    assert settled_difficulty(SignerSupport.NOT_APPLICABLE, kind) is None
    assert settled_reason(SignerSupport.NOT_APPLICABLE, kind) == ""


@pytest.mark.parametrize("kind", list(PrimitiveType))
@pytest.mark.parametrize(
    "support", [each for each in SignerSupport if each is not SignerSupport.NOT_APPLICABLE]
)
def test_the_kind_settles_nothing_where_a_signer_is_checked_or_unread(
    support: SignerSupport, kind: PrimitiveType
) -> None:
    """The signer answer comes first, and the kind is used for one answer only."""
    assert settles_without_signer(support, kind) is False
    assert settled_difficulty(support, kind) is SETTLED.get(support)
    assert settled_reason(support, kind) == SETTLED_DIFFICULTY_REASONS.get(support, "")


@pytest.mark.parametrize("support", list(SignerSupport))
def test_without_a_kind_only_the_signer_answer_is_used(support: SignerSupport) -> None:
    """The measurements stored before the rule by kind are split this way."""
    assert settles_without_signer(support, None) is False
    assert settled_difficulty(support) is SETTLED.get(support)
    assert settled_difficulty(support, None) is SETTLED.get(support)
    assert settled_reason(support) == SETTLED_DIFFICULTY_REASONS.get(support, "")


def test_every_label_the_scanner_answers_no_signer_for_has_a_rule() -> None:
    """A new label of this kind must be given a difficulty, or a model would decide it again."""
    no_account = [label for label, kind in LABEL_KINDS.items() if kind == NO_ACCOUNT]
    assert len(no_account) == 20
    for label in no_account:
        primitive = map_matched_pattern_to_primitive(label)
        assert primitive in SETTLED_WITHOUT_SIGNER, label
        assert settled_difficulty(SignerSupport.NOT_APPLICABLE, primitive) is not None
    # The one other way to that answer is ecrecover given a zero hash, which has a rule too.
    assert LABEL_KINDS["ecrecover"] != NO_ACCOUNT
    assert map_matched_pattern_to_primitive("ecrecover") in SETTLED_WITHOUT_SIGNER
    assert {map_matched_pattern_to_primitive(label) for label in [*no_account, "ecrecover"]} == set(
        SETTLED_WITHOUT_SIGNER
    )


def test_each_kind_has_a_reason_a_reader_can_be_shown() -> None:
    assert set(SETTLED_WITHOUT_SIGNER_REASONS) == set(SETTLED_WITHOUT_SIGNER)
    reasons = list(SETTLED_WITHOUT_SIGNER_REASONS.values())
    assert len(set(reasons)) == len(reasons)
    for reason in reasons:
        assert reason == reason.strip()
        assert reason.startswith("This line ") and reason.endswith(".")
        assert "\n" not in reason and "<" not in reason and "`" not in reason
        assert "  " not in reason
        assert 100 <= len(reason) <= 400
        assert reason.isascii()
        # The reason is shown beside "Settled by the scanner" and is given to a model as
        # fact, so it names neither.
        assert "scanner" not in reason.lower() and "model" not in reason.lower()


def test_the_reasons_by_kind_say_what_the_values_mean() -> None:
    for kind, difficulty in SETTLED_WITHOUT_SIGNER.items():
        reason = SETTLED_WITHOUT_SIGNER_REASONS[kind]
        if difficulty is MigrationDifficulty.MEDIUM:
            assert "cannot be kept" in reason
            assert reason.endswith("so no account has to move.")
        elif difficulty is MigrationDifficulty.HIGH:
            assert "cannot be kept" in reason or "has to be replaced" in reason
            assert "outside" in reason or "off-chain" in reason
            assert "no account has to move" not in reason
        else:
            assert "a quantum computer does not break" in reason
            assert "needs no change" in reason and "has to be replaced" in reason


def test_every_reason_names_one_value() -> None:
    """A stored reason is read back to its value, so no two rules may share a sentence."""
    reasons = settled_reasons()
    assert len(reasons) == len(SETTLED_DIFFICULTY) + len(SETTLED_WITHOUT_SIGNER) == 12
    for support, reason in SETTLED_DIFFICULTY_REASONS.items():
        assert reasons[reason] is SETTLED_DIFFICULTY[support]
    for kind, reason in SETTLED_WITHOUT_SIGNER_REASONS.items():
        assert reasons[reason] is SETTLED_WITHOUT_SIGNER[kind]
    assert "" not in reasons


def test_the_difficulty_values_are_defined_for_the_scanner() -> None:
    text = MigrationDifficulty.__doc__ or ""
    assert "MEDIUM" in text and "SETTLED_WITHOUT_SIGNER" in text


def test_each_settled_answer_has_one_plain_sentence_of_reason() -> None:
    assert set(SETTLED_DIFFICULTY_REASONS) == set(SETTLED_DIFFICULTY)
    reasons = list(SETTLED_DIFFICULTY_REASONS.values())
    assert len(set(reasons)) == len(reasons)
    for reason in reasons:
        assert reason == reason.strip()
        assert reason.endswith(".")
        assert "\n" not in reason and "<" not in reason and "`" not in reason
        assert 20 <= len(reason) <= 200
        assert reason.isascii()


def test_the_reasons_say_what_the_values_mean() -> None:
    for support, difficulty in SETTLED_DIFFICULTY.items():
        reason = SETTLED_DIFFICULTY_REASONS[support]
        if difficulty is MigrationDifficulty.LOW:
            assert "this code need not change" in reason
        elif difficulty is MigrationDifficulty.HIGH:
            assert "has to change" in reason or "have to change" in reason
        else:
            assert "other files" in reason


def test_the_rule_lives_with_the_schemas_and_needs_no_model() -> None:
    """The scanner's answer settles it, so the rule imports nothing from the model side."""
    text = Path(audit_schema.__file__).read_text(encoding="utf-8")
    assert "def settled_difficulty(" in text
    for line in text.splitlines():
        if line.startswith(("import ", "from ")):
            assert "llm" not in line and "openai" not in line and "scanner" not in line


# --- A finding carries the settled value -------------------------------------------------


@pytest.mark.parametrize(("support", "difficulty"), list(SETTLED.items()))
@pytest.mark.parametrize("said", list(MigrationDifficulty))
def test_a_settled_difficulty_replaces_whatever_the_model_said(
    support: SignerSupport, difficulty: MigrationDifficulty, said: MigrationDifficulty
) -> None:
    finding = merge_sink_with_classification(sink_with(support), payload(said))
    assert finding.migration_difficulty is difficulty
    assert finding.signer_support is support
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK


@pytest.mark.parametrize("support", [*NOT_SETTLED, None])
@pytest.mark.parametrize("said", list(MigrationDifficulty))
def test_the_model_decides_where_the_scanner_settles_nothing(
    support: SignerSupport | None, said: MigrationDifficulty
) -> None:
    finding = merge_sink_with_classification(sink_with(support, UNLISTED_PATTERN), payload(said))
    assert finding.primitive_type in NO_KIND_RULE
    assert finding.migration_difficulty is said


@pytest.mark.parametrize(
    ("pattern", "kind"),
    [
        ("P256.", PrimitiveType.P256),
        ("verifyNative", PrimitiveType.P256),
        ("RSA.", PrimitiveType.RSA),
        ("0x08", PrimitiveType.BN254_PRECOMPILE),
        ("0x0b", PrimitiveType.BLS12_PRECOMPILE),
        ("ecrecover", PrimitiveType.ECRECOVER),
        ("0x05", PrimitiveType.MODEXP_PRECOMPILE),
    ],
)
@pytest.mark.parametrize("said", list(MigrationDifficulty))
def test_the_kind_of_line_replaces_whatever_the_model_said(
    pattern: str, kind: PrimitiveType, said: MigrationDifficulty
) -> None:
    sink = sink_with(SignerSupport.NOT_APPLICABLE, pattern)
    finding = merge_sink_with_classification(sink, payload(said))
    assert finding.primitive_type is kind
    assert finding.migration_difficulty is BY_KIND[kind]


@pytest.mark.parametrize("support", [SignerSupport.NOT_REACHED, SignerSupport.NOT_ASSESSED, None])
@pytest.mark.parametrize("pattern", ["P256.", "RSA.", "0x08", "0x0b", "0x05"])
def test_the_model_decides_a_line_of_a_listed_kind_whose_signer_is_not_answered(
    support: SignerSupport | None, pattern: str
) -> None:
    for said in MigrationDifficulty:
        finding = merge_sink_with_classification(sink_with(support, pattern), payload(said))
        assert finding.migration_difficulty is said


def test_a_finding_from_an_older_scanner_is_left_to_the_model() -> None:
    finding = merge_sink_with_classification(sink_with(None), payload(MigrationDifficulty.LOW))
    assert finding.signer_support is SignerSupport.NOT_ASSESSED
    assert finding.migration_difficulty is MigrationDifficulty.LOW


def test_the_usage_and_the_texts_are_the_model_s_either_way() -> None:
    said = ClassificationPayload(
        usage_category=UsageCategory.TOKEN_PERMIT,
        migration_difficulty=MigrationDifficulty.MEDIUM,
        rationale="Why.",
        migration_guidance="How.",
    )
    finding = merge_sink_with_classification(sink_with(SignerSupport.KEY_ONLY), said)
    assert finding.usage_category is UsageCategory.TOKEN_PERMIT
    assert (finding.rationale, finding.migration_guidance) == ("Why.", "How.")
    assert finding.signer_note == "A note."


def test_an_unknown_signer_answer_is_refused() -> None:
    sink = sink_with(SignerSupport.KEY_ONLY)
    sink["signer_support"] = "ANYONE"
    with pytest.raises(ValueError):
        merge_sink_with_classification(sink, payload(MigrationDifficulty.LOW))


GOLDEN_SETTLED = [
    ("Safe.sol", 315, MigrationDifficulty.LOW),
    ("Safe.sol", 325, MigrationDifficulty.LOW),
    ("Safe.sol", 329, MigrationDifficulty.LOW),
    ("SignatureChecker.sol", 20, MigrationDifficulty.LOW),
    ("CompatibilityFallbackHandler.sol", 9, MigrationDifficulty.HIGH),
    ("ERC20Permit.sol", 15, MigrationDifficulty.HIGH),
    ("ECDSA.sol", 148, MigrationDifficulty.UNKNOWN),
]


@pytest.mark.parametrize(("name", "line", "difficulty"), GOLDEN_SETTLED)
def test_every_classifier_gives_a_golden_finding_its_settled_difficulty(
    name: str, line: int, difficulty: MigrationDifficulty
) -> None:
    sink = golden_sink(name, line)
    source = (GOLDEN / name).read_text(encoding="utf-8")
    # The model says MEDIUM, which the scanner never settles, so each result shows the rule.
    basic = classify_sink(sink, Scripted(answer()))
    guarded = classify_sink_with_guardrails(sink, Scripted(answer()), source_text=source)
    investigated = investigate_sink(sink, Scripted(answer()), source_text=source)
    client = Scripted(answer())
    full = classify_sink_for_full_mode(sink, client, source_text=source)
    for finding in (basic, guarded, investigated, full):
        assert finding.migration_difficulty is difficulty
        assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert len(client.calls) == 1


GOLDEN_BY_KIND = [
    ("RSA.sol", 20, MigrationDifficulty.MEDIUM),
    ("P256.sol", 61, MigrationDifficulty.MEDIUM),
    ("Groth16Verifier.sol", 6, MigrationDifficulty.HIGH),
    ("BLS12Verifier.sol", 7, MigrationDifficulty.HIGH),
    ("Modexp.sol", 6, MigrationDifficulty.UNKNOWN),
]


@pytest.mark.parametrize(("name", "line", "difficulty"), GOLDEN_BY_KIND)
def test_every_classifier_gives_a_line_that_checks_no_signer_the_difficulty_of_its_kind(
    name: str, line: int, difficulty: MigrationDifficulty
) -> None:
    sink = golden_sink(name, line)
    assert sink["signer_support"] == SignerSupport.NOT_APPLICABLE.value
    source = (GOLDEN / name).read_text(encoding="utf-8")
    for said in MigrationDifficulty:
        reply = answer(difficulty=said.value)
        basic = classify_sink(sink, Scripted(reply))
        guarded = classify_sink_with_guardrails(sink, Scripted(reply), source_text=source)
        investigated = investigate_sink(sink, Scripted(reply), source_text=source)
        client = Scripted(reply)
        full = classify_sink_for_full_mode(sink, client, source_text=source)
        for finding in (basic, guarded, investigated, full):
            assert finding.migration_difficulty is difficulty
        # A settled difficulty is not open to investigation, so one call is made.
        assert len(client.calls) == 1


def test_the_golden_findings_the_scanner_settles() -> None:
    settled: dict[tuple[str, int], MigrationDifficulty] = {}
    supports: Counter[str] = Counter()
    for path in sorted(GOLDEN.glob("*.sol")):
        for sink in scan_solidity_file(str(path)):
            support = SignerSupport(str(sink["signer_support"]))
            supports[support.value] += 1
            difficulty = settled_difficulty(support)
            if difficulty is not None:
                settled[(path.name, int(sink["line_number"]))] = difficulty
    assert settled == {(name, line): difficulty for name, line, difficulty in GOLDEN_SETTLED}
    assert supports == {
        "NOT_APPLICABLE": 13,
        "KEY_OR_CONTRACT": 4,
        "KEY_ONLY": 2,
        "CALLERS_UNKNOWN": 1,
    }


def test_the_kind_of_line_settles_every_other_golden_finding() -> None:
    by_kind: Counter[MigrationDifficulty] = Counter()
    for path in sorted(GOLDEN.glob("*.sol")):
        for sink in scan_solidity_file(str(path)):
            support = SignerSupport(str(sink["signer_support"]))
            if support is not SignerSupport.NOT_APPLICABLE:
                assert settled_difficulty(support) is not None
                continue
            kind = map_matched_pattern_to_primitive(str(sink["matched_pattern"]))
            difficulty = settled_difficulty(support, kind)
            assert difficulty is not None
            by_kind[difficulty] += 1
    assert by_kind == {
        MigrationDifficulty.MEDIUM: 7,
        MigrationDifficulty.HIGH: 5,
        MigrationDifficulty.UNKNOWN: 1,
    }


# --- Investigation -----------------------------------------------------------------------


@pytest.mark.parametrize("support", list(SETTLED))
def test_a_settled_unknown_is_not_open_to_investigation(support: SignerSupport) -> None:
    finding = finding_with(support, MigrationDifficulty.UNKNOWN, UsageCategory.AUTH_SIGNER_CHECK)
    assert is_ambiguous_finding(finding) is False


@pytest.mark.parametrize("kind", list(BY_KIND))
def test_an_unknown_settled_by_the_kind_of_line_is_not_open_to_investigation(
    kind: PrimitiveType,
) -> None:
    finding = finding_with(
        SignerSupport.NOT_APPLICABLE,
        MigrationDifficulty.UNKNOWN,
        UsageCategory.AUTH_SIGNER_CHECK,
        kind,
    )
    assert is_ambiguous_finding(finding) is False


@pytest.mark.parametrize("support", NOT_SETTLED)
def test_an_unknown_the_model_gave_is_open_to_investigation(support: SignerSupport) -> None:
    finding = finding_with(
        support, MigrationDifficulty.UNKNOWN, UsageCategory.AUTH_SIGNER_CHECK, PrimitiveType.ECDSA
    )
    assert is_ambiguous_finding(finding) is True
    for difficulty in (
        MigrationDifficulty.LOW,
        MigrationDifficulty.MEDIUM,
        MigrationDifficulty.HIGH,
    ):
        decided = finding.model_copy(update={"migration_difficulty": difficulty})
        assert is_ambiguous_finding(decided) is False


@pytest.mark.parametrize("support", list(SignerSupport))
def test_a_usage_of_other_is_open_to_investigation_whoever_set_the_difficulty(
    support: SignerSupport,
) -> None:
    for difficulty in MigrationDifficulty:
        assert is_ambiguous_finding(finding_with(support, difficulty, UsageCategory.OTHER)) is True


def test_full_mode_asks_once_about_a_library_line_whose_callers_are_elsewhere() -> None:
    """The model's UNKNOWN changes nothing there, so no second call is paid for."""
    sink = golden_sink("ECDSA.sol", 148)
    source = (GOLDEN / "ECDSA.sol").read_text(encoding="utf-8")
    client = Scripted(answer(difficulty="UNKNOWN"))
    finding = classify_sink_for_full_mode(sink, client, source_text=source)
    assert finding.migration_difficulty is MigrationDifficulty.UNKNOWN
    assert len(client.calls) == 1


def test_full_mode_asks_again_when_the_model_s_own_difficulty_is_unknown() -> None:
    """A scan of one file settles every line, so the signer answer is set as an older one."""
    sink = golden_sink("RSA.sol", 20)
    sink["signer_support"] = SignerSupport.NOT_REACHED.value
    source = (GOLDEN / "RSA.sol").read_text(encoding="utf-8")
    client = Scripted(answer(difficulty="UNKNOWN"), answer(difficulty="HIGH"))
    finding = classify_sink_for_full_mode(sink, client, source_text=source)
    assert finding.migration_difficulty is MigrationDifficulty.HIGH
    assert len(client.calls) == 2


def test_full_mode_asks_once_about_a_line_whose_difficulty_depends_on_the_use() -> None:
    sink = golden_sink("Modexp.sol", 6)
    source = (GOLDEN / "Modexp.sol").read_text(encoding="utf-8")
    client = Scripted(answer(difficulty="UNKNOWN"))
    finding = classify_sink_for_full_mode(sink, client, source_text=source)
    assert finding.migration_difficulty is MigrationDifficulty.UNKNOWN
    assert len(client.calls) == 1


def test_an_investigation_cannot_change_a_settled_difficulty() -> None:
    sink = golden_sink("Safe.sol", 329)
    source = (GOLDEN / "Safe.sol").read_text(encoding="utf-8")
    client = Scripted(answer(usage="OTHER", difficulty="HIGH"), answer(difficulty="HIGH"))
    finding = classify_sink_for_full_mode(sink, client, source_text=source)
    assert len(client.calls) == 2
    assert finding.usage_category is UsageCategory.AUTH_SIGNER_CHECK
    assert finding.migration_difficulty is MigrationDifficulty.LOW


def test_a_scan_only_finding_is_left_unclassified() -> None:
    """Scan-only output keeps OTHER and UNKNOWN as its mark of no classification."""
    for support in SignerSupport:
        finding = unclassified_finding(sink_with(support))
        assert finding.usage_category is UsageCategory.OTHER
        assert finding.migration_difficulty is MigrationDifficulty.UNKNOWN
        assert finding.signer_support is support


# --- The model is not told ---------------------------------------------------------------


def test_no_prompt_names_the_rule_or_its_reasons() -> None:
    """Telling the model what the scanner found made its usage answers worse (second run)."""
    from llm.classifier import build_classification_prompt, describe_classification_task

    sink = golden_sink("Safe.sol", 329)
    prompts = [build_classification_prompt(sink), describe_classification_task()]
    client = Scripted(answer())
    classify_sink_for_full_mode(
        sink, client, source_text=(GOLDEN / "Safe.sol").read_text(encoding="utf-8")
    )
    prompts.extend(prompt for _, prompt in client.calls)
    for prompt in prompts:
        assert "KEY_OR_CONTRACT" not in prompt
        assert "signer_support" not in prompt
        for reason in settled_reasons():
            assert reason not in prompt
