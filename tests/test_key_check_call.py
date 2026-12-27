"""The call that would ask the signer a key-only check names, in the code's own names.

``scanner.key_check`` reads three more things where the code names the signer and
takes the signature as bytes: the hash the recovery is given, whether the recovered
address is used for anything else, and whether the function is ``pure``.
``scanner.signer_support`` writes the call from them. The tests go through the
reader, the sentence, the scan, the contracts, the published data and the pages.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from corpus.index import IndexedFinding
from llm.guidance import build_guidance_prompt, describe_scanner_answer, notes_shown
from scanner import key_check
from scanner.functions import find_functions, function_index_at_line
from scanner.key_check import (
    BYTES,
    FIXED_VALUES,
    FROM_SIGNATURE,
    NAMED,
    NOT_READ,
    KeyCheck,
    KeyCheckReader,
)
from scanner.limits import MAX_EXPRESSION_CHARS, MAX_NOTE_NAME_CHARS
from scanner.signer_support import KEY_ONLY, SignerAnswer, _key_call
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source
from scanner.source_lines import line_starts
from scanner.source_set import scan_deployed_source_set
from scanner.web import scan_to_json
from schemas.audit_schema import (
    MAX_KEY_CHECK_CALL_CHARS,
    CryptographicFinding,
    signer_fields,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBSITE = REPO_ROOT / "website"
SOURCES = REPO_ROOT / "corpus" / "sources"

PARAMETERS = (
    "bytes32 h, bytes memory sig, address owner, uint8 v, bytes32 r, bytes32 s, Request memory req"
)
_RECOVERY = re.compile(r"(?<![\w$])(?:ecrecover|(?:try)?[rR]ecover\w*)\s*\(")
UNSAFE_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")

CALL = (
    "With OpenZeppelin SignatureChecker, the recovery and its comparison with owner become "
    "one call: SignatureChecker.isValidSignatureNow(owner, h, sig)."
)
STAND_IN = (
    "With OpenZeppelin SignatureChecker, the recovery and its comparison with owner become "
    "one call: SignatureChecker.isValidSignatureNow(owner, digest, sig), where digest stands "
    "for the hash the recovery is given now."
)
PURE = (
    " The function is declared pure and has to become view, because the call can call the signer."
)


def _source(
    body: str,
    *,
    parameters: str = PARAMETERS,
    header: str = "external",
    container: str = "contract C",
) -> str:
    lines = "".join(f"        {line}\n" for line in body.split("\n"))
    return f"{container} {{\n    function f({parameters}) {header} {{\n{lines}    }}\n}}\n"


def _read_in(source: str, reader: KeyCheckReader | None = None, nth: int = 0) -> KeyCheck:
    """Read the ``nth`` line of ``source`` that holds a recovery."""
    functions = find_functions(source)
    starts = line_starts(source)
    seen = 0
    for index, start in enumerate(starts):
        end = starts[index + 1] - 1 if index + 1 < len(starts) else len(source)
        if _RECOVERY.search(source, start, end) is None:
            continue
        if seen < nth:
            seen += 1
            continue
        local = function_index_at_line(functions, [f.start for f in functions], start, end)
        assert local is not None
        return (reader or KeyCheckReader(source)).read(functions[local], start, end)
    raise AssertionError("the source has no such recovery")


def _read(body: str, **shape: str) -> KeyCheck:
    return _read_in(_source(body, **shape))


def _check(**overrides: object) -> KeyCheck:
    fields: dict[str, object] = {
        "signer": NAMED,
        "signer_name": "owner",
        "form": BYTES,
        "carried_by": ("sig",),
        "hash_name": "h",
        "only_compared": True,
        "pure": False,
    }
    fields.update(overrides)
    return KeyCheck(**fields)  # type: ignore[arg-type]


# --- The hash the recovery is given ----------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("require(ECDSA.recover(h, sig) == owner);", "h"),
        ("require(ECDSA . recover( h , sig ) == owner);", "h"),
        ("require(recover(h, sig) == owner);", "h"),
        ("require(ECDSA.tryRecover(h, sig) == owner);", "h"),
        ("require(h.recover(sig) == owner);", "h"),
        ("require(h . recover(sig) == owner);", "h"),
        ("require(req.hash.recover(sig) == owner);", "req.hash"),
        ("require(req . hash . recover(sig) == owner);", "req.hash"),
        ("require(ECDSA.recover(req.hash, sig) == owner);", "req.hash"),
        ("address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);", "h"),
        ("address signer = h.recover(sig);\nrequire(signer == owner);", "h"),
    ],
)
def test_the_hash_is_read_as_a_first_argument_and_as_what_the_call_is_written_on(
    body: str, expected: str
) -> None:
    check = _read(body)
    assert (check.signer, check.form) == (NAMED, BYTES)
    assert check.hash_name == expected


@pytest.mark.parametrize(
    "body",
    [
        "require(ECDSA.recover(keccak256(abi.encode(h)), sig) == owner);",
        "require(ECDSA.recover(_hash(h), sig) == owner);",
        "require(_hash(h).recover(sig) == owner);",
        "require(Hashes.toEthSigned(h).recover(sig) == owner);",
        "require(ECDSA.recover(hashes[0], sig) == owner);",
        "require(hashes[0].recover(sig) == owner);",
        "require(ECDSA.recover(bytes32(h), sig) == owner);",
        "require(ECDSA.recover(h ^ h, sig) == owner);",
        'require(ECDSA.recover(keccak256("text"), sig) == owner);',
    ],
)
def test_a_hash_that_is_not_one_name_is_not_given_back(body: str) -> None:
    check = _read(body)
    assert (check.signer, check.signer_name, check.form) == (NAMED, "owner", BYTES)
    assert check.hash_name == ""
    assert check.only_compared is True


def test_a_hash_too_long_to_be_one_name_is_not_given_back() -> None:
    long_name = "h" * (MAX_EXPRESSION_CHARS + 1)
    check = _read(
        f"require(ECDSA.recover({long_name}, sig) == owner);",
        parameters=f"bytes32 {long_name}, bytes memory sig, address owner",
    )
    assert (check.signer, check.form, check.hash_name) == (NAMED, BYTES, "")
    at_limit = "h" * MAX_EXPRESSION_CHARS
    check = _read(
        f"require(ECDSA.recover({at_limit}, sig) == owner);",
        parameters=f"bytes32 {at_limit}, bytes memory sig, address owner",
    )
    assert check.hash_name == at_limit


# --- Whether the recovered address is used for anything else ---------------------------


@pytest.mark.parametrize(
    "body",
    [
        "require(ECDSA.recover(h, sig) == owner);",
        "return ECDSA.recover(h, sig) == owner;",
        "if (ECDSA.recover(h, sig) != owner) revert Bad();",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        "address signer = ECDSA.recover(h, sig);\nrequire(owner == signer);",
        "address signer = ECDSA.recover(h, sig);\nif (signer != owner) revert Bad();",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer != address(0));\n"
        "require(signer == owner);",
        "address signer = ECDSA.recover(h, sig);\nreturn nonce == 1 && signer == owner;",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\n"
        "require(signer == owner);",
    ],
)
def test_an_address_that_is_only_compared_is_said_to_be(body: str) -> None:
    check = _read(body)
    assert (check.signer, check.signer_name) == (NAMED, "owner")
    assert check.only_compared is True


@pytest.mark.parametrize(
    "body",
    [
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\nemit Signed(signer);",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\nlast = signer;",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\nreturn signer;",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\n_note(signer);",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\n"
        "if (signer == blocked) revert Bad();",
        "address signer;\nsigner = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        "(address signer, ) = ECDSA.tryRecover(h, sig);\nrequire(signer == owner);",
        "(address signer, ECDSA.RecoverError err, ) = ECDSA.tryRecover(h, sig);\n"
        "require(err == ECDSA.RecoverError.NoError);\nrequire(signer == owner);",
    ],
)
def test_an_address_used_for_anything_else_is_not_said_to_be_only_compared(body: str) -> None:
    check = _read(body)
    assert (check.signer, check.signer_name, check.form) == (NAMED, "owner", BYTES)
    assert check.only_compared is False
    assert _key_call(check) == ""


def test_a_local_declared_among_the_values_returned_is_not_only_compared() -> None:
    """The function hands the address back without a ``return``, so the recovery cannot go."""
    check = _read(
        "signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        header="external returns (address signer)",
    )
    assert (check.signer, check.signer_name, check.form) == (NAMED, "owner", BYTES)
    assert check.only_compared is False


def test_a_payable_local_is_a_declaration_too() -> None:
    check = _read(
        "address payable signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
    )
    assert (check.signer, check.only_compared) == (NAMED, True)


@pytest.mark.parametrize(
    "body",
    [
        "myaddress signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        "x.address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        "uint160 signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
    ],
)
def test_a_word_that_only_ends_in_address_is_not_a_declaration(body: str) -> None:
    assert _read(body).only_compared is False


# --- pure ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("external pure", True),
        ("internal pure returns (bool)", True),
        ("public pure virtual override", True),
        ("external", False),
        ("external view", False),
        ("external impure", False),
        ("external purely", False),
        ("external pure_", False),
        ("external $pure", False),
    ],
)
def test_pure_is_read_from_the_words_after_the_parameters(header: str, expected: bool) -> None:
    body = "require(ECDSA.recover(h, sig) == owner);"
    check = _read(body, header=header)
    if "internal" in header:
        # The form is read only for a function that can be called directly.
        assert check == KeyCheck(NAMED, "owner", NOT_READ, ())
        return
    assert check.pure is expected


def test_a_parameter_named_pure_does_not_make_the_function_pure() -> None:
    check = _read(
        "require(ECDSA.recover(h, sig) == owner);",
        parameters="bytes32 h, bytes memory sig, address owner, bool pure_flag",
    )
    assert check.pure is False


def test_pure_is_read_once_for_a_function_with_two_recoveries() -> None:
    source = _source(
        "require(ECDSA.recover(h, sig) == owner);\nrequire(ECDSA.recover(h, sig) == owner);",
        header="external pure",
    )
    reader = KeyCheckReader(source)
    assert _read_in(source, reader, 0).pure is True
    before = reader._budget
    assert _read_in(source, reader, 1).pure is True
    # The second reading spends on its line, its comparison and its hash, and not on the header.
    assert set(reader._pure.values()) == {True}
    header_chars = len(" external pure ")
    assert before - reader._budget < key_check._LOOK_COST + 200
    assert header_chars < 200


# --- Nothing more is read where no call could be written -------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "require(ecrecover(h, v, r, s) == owner);",
        "require(ECDSA.recover(h, v, r, s) == owner);",
        "address signer = ecrecover(h, v, r, s);\nrequire(table[signer]);",
        "address signer = ECDSA.recover(h, sig);\nrequire(table[signer]);",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owners[0]);",
        "bool ok = ECDSA.recover(h, sig) == owner;",
    ],
)
def test_the_three_are_read_only_for_a_named_signer_and_a_bytes_signature(body: str) -> None:
    check = _read(body, header="external pure")
    assert (check.signer, check.form) != (NAMED, BYTES)
    assert (check.hash_name, check.only_compared, check.pure) == ("", False, False)
    assert _key_call(check) == ""


def test_a_key_check_has_none_of_the_three_unless_it_says_so() -> None:
    check = KeyCheck(NAMED, "owner", BYTES, ("sig",))
    assert (check.hash_name, check.only_compared, check.pure) == ("", False, False)
    assert _key_call(check) == ""


def test_nothing_of_the_three_is_read_once_the_budget_is_used_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _source("require(ECDSA.recover(h, sig) == owner);", header="external pure")
    assert _read_in(source) == KeyCheck(NAMED, "owner", BYTES, ("sig",), "h", True, True)
    monkeypatch.setattr(key_check, "SCAN_FACTOR", 0)
    monkeypatch.setattr(key_check, "SCAN_FIXED", 0)
    assert _read_in(source) == KeyCheck()


def test_a_budget_that_ends_before_the_hash_leaves_it_and_pure_unread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _source("require(ECDSA.recover(h, sig) == owner);", header="external pure")
    line = len("        require(ECDSA.recover(h, sig) == owner);")
    header = len("function f(") + len(PARAMETERS) + 1
    monkeypatch.setattr(key_check, "SCAN_FACTOR", 0)
    monkeypatch.setattr(key_check, "SCAN_FIXED", line + header + key_check._LOOK_COST)
    check = _read_in(source)
    assert (check.signer, check.signer_name, check.form) == (NAMED, "owner", BYTES)
    assert (check.hash_name, check.pure) == ("", False)
    assert "digest stands for the hash" in _key_call(check)


# --- The sentence ----------------------------------------------------------------------


def test_the_call_is_written_in_the_code_s_own_names() -> None:
    assert _key_call(_check()) == CALL


def test_a_hash_without_a_name_is_given_a_stand_in_and_the_sentence_says_so() -> None:
    assert _key_call(_check(hash_name="")) == STAND_IN


def test_a_pure_function_is_told_it_has_to_become_view() -> None:
    assert _key_call(_check(pure=True)) == CALL + PURE
    assert _key_call(_check(pure=True, hash_name="")) == STAND_IN + PURE


@pytest.mark.parametrize(
    ("signer", "signature", "stand_in"),
    [
        ("owner", "sig", "digest"),
        ("digest", "sig", "hash"),
        ("owner", "digest", "hash"),
        ("digest", "hash", "messageHash"),
        ("hash", "digest", "messageHash"),
        ("hash", "messageHash", "digest"),
    ],
)
def test_the_stand_in_is_a_name_the_call_does_not_already_use(
    signer: str, signature: str, stand_in: str
) -> None:
    text = _key_call(_check(signer_name=signer, carried_by=(signature,), hash_name=""))
    assert f"isValidSignatureNow({signer}, {stand_in}, {signature})," in text
    assert f"where {stand_in} stands for the hash the recovery is given now." in text


@pytest.mark.parametrize(
    "overrides",
    [
        {"signer": FROM_SIGNATURE},
        {"signer": NOT_READ},
        {"form": FIXED_VALUES},
        {"form": NOT_READ},
        {"only_compared": False},
        {"carried_by": ()},
        {"carried_by": ("r", "s")},
        {"carried_by": ("",)},
        {"signer_name": ""},
        {"signer_name": "o" * (MAX_NOTE_NAME_CHARS + 1)},
        {"carried_by": ("s" * (MAX_NOTE_NAME_CHARS + 1),)},
        {"hash_name": "h" * (MAX_NOTE_NAME_CHARS + 1)},
    ],
)
def test_no_call_is_written_where_something_would_have_to_be_guessed_or_cut(
    overrides: dict[str, object],
) -> None:
    assert _key_call(_check(**overrides)) == ""


def test_the_longest_call_fits_the_limit_of_the_schema() -> None:
    longest = max(
        (
            _key_call(
                _check(
                    signer_name="a" * MAX_NOTE_NAME_CHARS,
                    carried_by=("b" * MAX_NOTE_NAME_CHARS,),
                    hash_name=hash_name,
                    pure=True,
                )
            )
            for hash_name in ("c" * MAX_NOTE_NAME_CHARS, "")
        ),
        key=len,
    )
    assert 400 < len(longest) <= MAX_KEY_CHECK_CALL_CHARS
    assert MAX_KEY_CHECK_CALL_CHARS == 500


@pytest.mark.parametrize(
    "overrides",
    [
        {"signer_name": "x", "carried_by": ("x",)},
        {"signer_name": "x", "hash_name": "x"},
        {"carried_by": ("x",), "hash_name": "x"},
    ],
)
def test_one_name_read_for_two_of_the_three_leaves_no_call(overrides: dict[str, object]) -> None:
    """No code that compiles has it, so the reader has misread something."""
    assert _key_call(_check(**overrides)) == ""


def test_the_answer_of_the_signer_module_has_no_call_unless_it_says_so() -> None:
    assert SignerAnswer(KEY_ONLY, "Why.").key_call == ""


# --- The scan --------------------------------------------------------------------------


def test_a_scan_gives_the_call_for_a_check_it_read_whole() -> None:
    (finding,) = scan_solidity_source(_source("require(ECDSA.recover(h, sig) == owner);"))
    assert finding["signer_support"] == KEY_ONLY
    assert finding["key_check_call"] == CALL
    assert list(finding)[-2:] == ["key_check_note", "key_check_call"]


def test_a_scan_says_a_pure_function_has_to_become_view() -> None:
    (finding,) = scan_solidity_source(
        _source("return ECDSA.recover(h, sig) == owner;", header="external pure returns (bool)")
    )
    assert finding["key_check_call"] == CALL + PURE


@pytest.mark.parametrize(
    "body",
    [
        "require(ecrecover(h, v, r, s) == owner);",
        "address signer = ECDSA.recover(h, sig);\nrequire(table[signer]);",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\nemit Signed(signer);",
        "ECDSA.recover(h, sig);",
        "require(SignatureChecker.isValidSignatureNow(owner, h, sig));",
    ],
)
def test_a_scan_gives_no_call_for_any_other_finding(body: str) -> None:
    findings = scan_solidity_source(_source(body))
    assert findings
    assert [finding["key_check_call"] for finding in findings] == [""] * len(findings)


def test_a_scan_of_an_internal_function_gives_no_call() -> None:
    (finding,) = scan_solidity_source(
        _source("require(ECDSA.recover(h, sig) == owner);", header="internal")
    )
    assert finding["key_check_call"] == ""


def test_a_scan_gives_the_same_call_every_time() -> None:
    source = _source("require(ECDSA.recover(_hash(h), sig) == owner);")
    first = scan_solidity_source(source)
    assert first == scan_solidity_source(source)
    assert first[0]["key_check_call"] == STAND_IN


def test_a_call_holds_nothing_but_the_sentence_and_names() -> None:
    """Names are matched as identifiers, so no markup can ride in on one."""
    source = _source(
        "require(ECDSA.recover($h_1, _sig$) == $owner.key);",
        parameters="bytes32 $h_1, bytes memory _sig$, Owner memory $owner",
    )
    (finding,) = scan_solidity_source(source)
    call = str(finding["key_check_call"])
    assert "isValidSignatureNow($owner.key, $h_1, _sig$)." in call
    assert re.fullmatch(r"[A-Za-z0-9_$., ():]+", call)


def test_a_string_that_looks_like_a_recovery_gives_no_call() -> None:
    findings = scan_solidity_source(
        _source('string memory text = "require(ECDSA.recover(h, sig) == owner);";')
    )
    assert findings == []


def test_a_deployed_set_carries_the_call() -> None:
    sources = {"C.sol": _source("require(ECDSA.recover(h, sig) == owner);")}
    scan = scan_deployed_source_set(sources, "C")
    assert scan.contract_found
    (finding,) = scan.findings
    assert finding["key_check_call"] == CALL


def test_a_deployed_set_takes_the_call_from_its_own_answer() -> None:
    """Found by a seeded fault: the call of the file's own scan was left on the finding.

    Scanned alone, the file has a call. The contract that is deployed does not
    reach the function, so its answer has none.
    """
    sources = {
        "C.sol": _source("require(ECDSA.recover(h, sig) == owner);"),
        "D.sol": "contract D {\n    function g() external {}\n}\n",
    }
    (alone,) = scan_solidity_source(sources["C.sol"])
    assert alone["key_check_call"] == CALL
    (finding,) = scan_deployed_source_set(sources, "D").findings
    assert finding["signer_support"] != KEY_ONLY
    assert (finding["key_check_note"], finding["key_check_call"]) == ("", "")
    (reached,) = scan_deployed_source_set(sources, "C").findings
    assert reached["key_check_call"] == CALL


def test_the_browser_scanner_carries_the_call() -> None:
    outcome = json.loads(scan_to_json(_source("require(ECDSA.recover(h, sig) == owner);")))
    assert outcome["ok"] is True
    (finding,) = outcome["findings"]
    assert finding["key_check_call"] == CALL
    (other,) = json.loads(scan_to_json(_source("ecrecover(h, v, r, s);")))["findings"]
    assert other["key_check_call"] == ""


# --- The contracts ---------------------------------------------------------------------


def _payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "file_path": "A.sol",
        "line_number": 3,
        "primitive_type": "ECRECOVER",
        "usage_category": "OTHER",
        "migration_difficulty": "UNKNOWN",
        "matched_pattern": "ecrecover",
        "sink_line": "ecrecover(h, v, r, s);",
        "context_window": "ecrecover(h, v, r, s);\n",
    }
    payload.update(overrides)
    return payload


def _indexed(**overrides: object) -> dict[str, object]:
    payload = _payload(finding_id="corpus:A.sol:3", corpus_id="corpus", revision="r1")
    payload.update(overrides)
    return payload


def test_the_call_defaults_to_none_when_omitted() -> None:
    assert CryptographicFinding.model_validate(_payload()).key_check_call == ""
    assert IndexedFinding.model_validate(_indexed()).key_check_call == ""
    assert signer_fields({})["key_check_call"] == ""


def test_signer_fields_reads_the_call_of_a_scanner_finding() -> None:
    fields = signer_fields({"signer_support": "KEY_ONLY", "key_check_call": CALL})
    assert fields["key_check_call"] == CALL
    finding = CryptographicFinding.model_validate(_payload(**fields))
    assert finding.key_check_call == CALL


@pytest.mark.parametrize("model", [CryptographicFinding, IndexedFinding])
def test_the_call_round_trips_through_json(
    model: type[CryptographicFinding] | type[IndexedFinding],
) -> None:
    payload = _indexed if model is IndexedFinding else _payload
    finding = model.model_validate(payload(key_check_call=CALL))
    assert model.model_validate_json(finding.model_dump_json()) == finding
    assert json.loads(finding.model_dump_json())["key_check_call"] == CALL


@pytest.mark.parametrize("model", [CryptographicFinding, IndexedFinding])
def test_a_call_at_the_limit_is_accepted_and_one_past_it_is_refused(
    model: type[CryptographicFinding] | type[IndexedFinding],
) -> None:
    payload = _indexed if model is IndexedFinding else _payload
    model.model_validate(payload(key_check_call="c" * MAX_KEY_CHECK_CALL_CHARS))
    with pytest.raises(ValidationError):
        model.model_validate(payload(key_check_call="c" * (MAX_KEY_CHECK_CALL_CHARS + 1)))


@pytest.mark.parametrize("value", [None, 3, 1.5, True, ["call"], {"call": "x"}])
@pytest.mark.parametrize("model", [CryptographicFinding, IndexedFinding])
def test_a_call_that_is_not_text_is_refused(
    model: type[CryptographicFinding] | type[IndexedFinding], value: object
) -> None:
    payload = _indexed if model is IndexedFinding else _payload
    with pytest.raises(ValidationError):
        model.model_validate(payload(key_check_call=value))


@pytest.mark.parametrize("model", [CryptographicFinding, IndexedFinding])
def test_a_field_that_only_looks_like_the_call_is_refused(
    model: type[CryptographicFinding] | type[IndexedFinding],
) -> None:
    payload = _indexed if model is IndexedFinding else _payload
    with pytest.raises(ValidationError):
        model.model_validate(payload(key_check_calls=CALL))


def test_the_guidance_prompt_holds_the_call_only_for_a_finding_that_has_one() -> None:
    """Since issue #236 the call is given to the guidance step. Before, it was kept out."""
    fields = {
        "signer_support": "KEY_ONLY",
        "signer_note": "Why.",
        "expected_signer": "NAMED",
        "signature_form": "BYTES",
        "key_check_note": "What a fix needs.",
    }
    without = CryptographicFinding.model_validate(_payload(**fields))
    with_call = CryptographicFinding.model_validate(_payload(**fields, key_check_call=CALL))
    notes = notes_shown(without)
    assert notes_shown(with_call) == notes
    assert describe_scanner_answer(with_call) != describe_scanner_answer(without)
    assert CALL in build_guidance_prompt(with_call, notes)
    assert "isValidSignatureNow" not in build_guidance_prompt(without, notes)


# --- The published data ----------------------------------------------------------------

VALIDATOR_ANNOUNCE = (
    "With OpenZeppelin SignatureChecker, the recovery and its comparison with _validator "
    "become one call: SignatureChecker.isValidSignatureNow(_validator, _announcementDigest, "
    "_signature)."
)
FORWARDER = (
    "With OpenZeppelin SignatureChecker, the recovery and its comparison with req.from become "
    "one call: SignatureChecker.isValidSignatureNow(req.from, digest, signature), where digest "
    "stands for the hash the recovery is given now."
)


def _published(name: str) -> list[dict[str, object]]:
    data = json.loads((WEBSITE / "data" / name).read_text(encoding="utf-8"))
    if name == "findings_index.json":
        return [finding for entry in data["entries"] for finding in entry["findings"]]
    return [finding for sample in data.values() for finding in sample["findings"]]


def test_the_index_gives_the_call_for_two_findings_and_no_other() -> None:
    calls = {
        f"{finding['file_path']}:{finding['line_number']}": finding["key_check_call"]
        for finding in _published("findings_index.json")
        if finding["key_check_call"]
    }
    assert calls == {"ValidatorAnnounce.sol:74": VALIDATOR_ANNOUNCE, "Forwarder.sol:47": FORWARDER}
    assert len(_published("findings_index.json")) == 45


def test_the_stored_samples_show_the_three_cases() -> None:
    """A call with the code's own hash, a call with a stand-in, and a check that gets none."""
    findings = _published("sample_scans.json")
    assert len(findings) == 23
    shown = {
        f"{Path(str(finding['file_path'])).name}:{finding['line_number']}": (
            finding["expected_signer"],
            finding["signature_form"],
            finding["key_check_call"],
        )
        for finding in findings
        if finding["key_check_note"]
    }
    assert shown == {
        "ValidatorAnnounce.sol:74": (NAMED, BYTES, VALIDATOR_ANNOUNCE),
        "Forwarder.sol:47": (NAMED, BYTES, FORWARDER),
        "OCR2Base.sol:328": (FROM_SIGNATURE, FIXED_VALUES, ""),
        "ERC20Permit.sol:15": (NOT_READ, BYTES, ""),
    }
    assert sum(bool(finding["key_check_call"]) for finding in findings) == 2


def test_a_sample_copied_from_a_tracked_source_shows_what_the_findings_page_shows() -> None:
    """The scanner's rows and the stored answer are those of the tracked finding."""
    tracked = {
        (finding["file_path"], finding["line_number"]): finding
        for finding in _published("findings_index.json")
    }
    data = WEBSITE / "data"
    corpus = {
        entry["finding_id"]: entry
        for entry in json.loads((data / "classified_findings.json").read_text(encoding="utf-8"))[
            "classifications"
        ]
    }
    samples = {
        entry["finding_id"]: entry
        for entry in json.loads((data / "sample_classifications.json").read_text(encoding="utf-8"))[
            "classifications"
        ]
    }
    seen = 0
    for finding in _published("sample_scans.json"):
        name = Path(str(finding["file_path"])).name
        if name not in {"ValidatorAnnounce.sol", "Forwarder.sol", "OCR2Base.sol"}:
            continue
        seen += 1
        same = tracked[(name, finding["line_number"])]
        for field in ("expected_signer", "signature_form", "key_check_note", "key_check_call"):
            assert finding[field] == same[field], (name, field)
        answer = samples[f"{name}:{finding['line_number']}:{finding['matched_pattern']}"]
        stored = corpus[str(same["finding_id"])]
        for field in ("usage_category", "rationale", "migration_guidance", "guidance_model"):
            assert answer[field] == stored[field], (name, field)
        assert answer["migration_difficulty"] == "HIGH"
        assert answer["difficulty_by"] == "SCANNER"
    assert seen == 3


@pytest.mark.parametrize(
    ("folder", "name", "line", "expected", "lines"),
    [
        (
            "hyperlane-monorepo",
            "ValidatorAnnounce.sol",
            74,
            VALIDATOR_ANNOUNCE,
            (
                "address _signer = ECDSA.recover(_announcementDigest, _signature);",
                'require(_signer == _validator, "!signature");',
            ),
        ),
        (
            "thirdweb-contracts",
            "Forwarder.sol",
            47,
            FORWARDER,
            (
                ").recover(signature);",
                "return _nonces[req.from] == req.nonce && signer == req.from;",
            ),
        ),
    ],
)
def test_the_two_calls_are_those_of_the_tracked_source(
    folder: str, name: str, line: int, expected: str, lines: tuple[str, ...]
) -> None:
    """Each was read against its source: the lines the call replaces are pinned here."""
    (path,) = [found for found in sorted(SOURCES.rglob(name)) if folder in found.parts]
    text = path.read_text(encoding="utf-8")
    for written in lines:
        assert written in text
    by_line = {int(finding["line_number"]): finding for finding in scan_solidity_file(path)}
    assert by_line[line]["key_check_call"] == expected
    # The recovered address has no use but its declaration and its comparison.
    holder = "_signer" if name == "ValidatorAnnounce.sol" else "signer"
    assert len(re.findall(rf"(?<![\w$.]){holder}(?![\w$])", text)) == 2


@pytest.mark.parametrize("name", ["findings_index.json", "sample_scans.json"])
def test_no_published_call_is_longer_than_the_pages_show_or_holds_markup(name: str) -> None:
    calls = [str(finding["key_check_call"]) for finding in _published(name)]
    assert all(len(call) <= MAX_KEY_CHECK_CALL_CHARS for call in calls)
    assert all("<" not in call and ">" not in call for call in calls)


# --- The pages -------------------------------------------------------------------------

PAGES = (
    ("findings.html", "index.js", "i-key-call", "#index-detail .key-call"),
    ("auditor.html", "auditor.js", "d-key-call", "#detail .key-call"),
)


def _page(name: str) -> str:
    return (WEBSITE / name).read_text(encoding="utf-8")


def _function(script: str, name: str) -> str:
    start = script.index(f"function {name}(")
    end = script.index("\n}\n", start)
    return " ".join(script[start : end + 3].split())


@pytest.mark.parametrize(("page", "script", "row", "selector"), PAGES)
def test_the_row_is_in_the_page_under_the_note_and_hidden_until_a_call_is_shown(
    page: str, script: str, row: str, selector: str
) -> None:
    html = _page(page)
    assert html.count('<dt class="key-call" hidden>The check, rewritten</dt>') == 1
    assert html.count(f'<dd class="prose key-call" id="{row}" hidden></dd>') == 1
    assert html.count("key-call") == 3
    note = html.index('<dt class="key-check" hidden>')
    assert note < html.index('<dt class="key-call" hidden>') < html.index("<dt>", note + 1)


@pytest.mark.parametrize(("page", "script", "row", "selector"), PAGES)
def test_the_call_is_taken_only_as_text_and_cut_at_the_schema_limit(
    page: str, script: str, row: str, selector: str
) -> None:
    source = _page(script)
    (limit,) = re.findall(r"^const MAX_KEY_CHECK_CALL_CHARS = (\d+);$", source, flags=re.MULTILINE)
    assert int(limit) == MAX_KEY_CHECK_CALL_CHARS
    body = _function(source, "keyCheckCall")
    assert 'finding && typeof finding === "object" ? finding.key_check_call : ""' in body
    assert 'typeof call === "string" ? call.slice(0, MAX_KEY_CHECK_CALL_CHARS) : ""' in body
    assert not any(sink in body for sink in UNSAFE_SINKS)


@pytest.mark.parametrize(("page", "script", "row", "selector"), PAGES)
def test_the_row_is_written_as_text_and_hidden_where_there_is_no_call(
    page: str, script: str, row: str, selector: str
) -> None:
    source = _page(script)
    body = _function(source, "showKeyCall")
    assert "const call = keyCheckCall(finding);" in body
    assert "textContent = call" in body or f'setText("#{row}", call)' in body
    assert f'document.querySelectorAll("{selector}").forEach((element) => {{' in body
    assert "element.hidden = !call;" in body
    assert not any(sink in body for sink in UNSAFE_SINKS)
    assert not any(sink in source for sink in UNSAFE_SINKS)
    # Shown with the note, each time a finding is opened.
    assert source.count("showKeyCall(finding);") == 1
    shown = source.index("showKeyCheck(finding);")
    assert source.index("showKeyCall(finding);") - shown < 60


def test_the_auditor_keeps_the_call_of_a_scan_run_in_the_browser() -> None:
    """The Auditor copies the fields it knows from a live scan: one it left out is never shown."""
    body = _function(_page("auditor.js"), "readOutcome")
    assert "key_check_call: keyCheckCall(item)," in body
    assert "item.key_check_call" not in body


def test_the_bundle_the_browser_runs_writes_the_call() -> None:
    bundle = json.loads(_page("data/scanner_bundle.json"))
    text = json.dumps(bundle)
    assert "SignatureChecker.isValidSignatureNow({name}, {hash}, {signature})" in text
    assert "key_check_call" in text


# --- The README ------------------------------------------------------------------------


def test_the_readme_says_what_is_written_for_how_many_and_what_is_not_settled() -> None:
    readme = " ".join((REPO_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "**The check, rewritten.**" in readme
    assert (
        "`SignatureChecker.isValidSignatureNow(_validator, _announcementDigest, _signature)`"
        in (readme)
    )
    calls = [finding for finding in _published("findings_index.json") if finding["key_check_call"]]
    assert f"written for {len(calls)} of the {len(_published('findings_index.json'))} findings" in (
        readme
    )
    assert f"longer than {MAX_NOTE_NAME_CHARS} characters" in readme
    assert "It is not given to the guidance step." not in readme
    assert "The guidance step is given the call for those findings" in readme
    assert "or writes one with a stand-in name and does not say what the name stands for" in readme
    assert "It does not compile the result." in readme
    assert 'shows the sentence under "The check, rewritten"' in readme


def test_the_readme_names_the_three_samples_that_show_a_key_only_check() -> None:
    readme = " ".join((REPO_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "Three of the samples are there to show a [key-only check]" in readme
    for name in ("ValidatorAnnounce.sol", "Forwarder.sol", "OCR2Base.sol"):
        assert (WEBSITE / "samples" / name).is_file()
        assert f"`{name}`" in readme
    assert "16 of the 23 sample findings are also findings of the tracked corpus" in readme
