"""What a key-only check would need before it could accept a contract signer.

``scanner.key_check`` reads two things for one key recovery: whether the code
names the signer it expects, and how the signature reaches the function. The
tests go value by value, then through everything that must stay ``NOT_READ``,
then the scan, the notes and the tracked sources.
"""

from __future__ import annotations

import ast
import json
import re
import sys
import time
from pathlib import Path

import pytest

from scanner import key_check
from scanner.functions import find_functions, function_index_at_line
from scanner.key_check import (
    BYTES,
    FIXED_VALUES,
    FORM_VALUES,
    FROM_SIGNATURE,
    NAMED,
    NOT_READ,
    SIGNER_VALUES,
    KeyCheck,
    KeyCheckReader,
)
from scanner.lexer import prepare_source_for_scan
from scanner.limits import MAX_CALL_SPAN, MAX_EXPRESSION_CHARS, MAX_NOTE_NAME_CHARS
from scanner.signer_support import KEY_ONLY, SignerAnswer, _key_note
from scanner.sink_scanner import scan_solidity_file, scan_solidity_source
from scanner.source_lines import line_starts
from scanner.source_set import scan_deployed_source_set
from schemas.audit_schema import MAX_KEY_CHECK_NOTE_CHARS, ExpectedSigner, SignatureForm

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCES = REPO_ROOT / "corpus" / "sources"
GOLDEN = REPO_ROOT / "evals" / "golden_dataset"
TIME_BUDGET_SECONDS = 5.0

PARAMETERS = "bytes32 h, bytes memory sig, address owner, uint8 v, bytes32 r, bytes32 s"
_RECOVERY = re.compile(r"(?<![\w$])(?:ecrecover|(?:try)?[rR]ecover\w*)\s*\(")


def _source(
    body: str,
    *,
    parameters: str = PARAMETERS,
    header: str = "external",
    container: str = "contract C",
) -> str:
    lines = "".join(f"        {line}\n" for line in body.split("\n"))
    return f"{container} {{\n    function f({parameters}) {header} {{\n{lines}    }}\n}}\n"


def _read_in(source: str, reader: KeyCheckReader | None = None) -> KeyCheck:
    """Read the first line of ``source`` that holds a recovery."""
    functions = find_functions(source)
    starts = line_starts(source)
    for index, start in enumerate(starts):
        end = starts[index + 1] - 1 if index + 1 < len(starts) else len(source)
        if _RECOVERY.search(source, start, end) is None:
            continue
        local = function_index_at_line(functions, [f.start for f in functions], start, end)
        assert local is not None
        return (reader or KeyCheckReader(source)).read(functions[local], start, end)
    raise AssertionError("the source has no recovery")


def _read(body: str, **shape: str) -> KeyCheck:
    return _read_in(_source(body, **shape))


def _signer(body: str, **shape: str) -> tuple[str, str]:
    check = _read(body, **shape)
    return check.signer, check.signer_name


def _form(body: str, **shape: str) -> tuple[str, tuple[str, ...]]:
    check = _read(body, **shape)
    return check.form, check.carried_by


def _scanned(source: str) -> list[tuple[str, str, str]]:
    return [
        (
            str(finding["expected_signer"]),
            str(finding["signature_form"]),
            str(finding["key_check_note"]),
        )
        for finding in scan_solidity_source(source)
    ]


# --- The values ------------------------------------------------------------------------


def test_the_values_are_those_of_the_schema() -> None:
    assert set(SIGNER_VALUES) == {member.value for member in ExpectedSigner}
    assert set(FORM_VALUES) == {member.value for member in SignatureForm}
    assert NOT_READ in SIGNER_VALUES
    assert NOT_READ in FORM_VALUES


def test_a_check_with_nothing_read_says_so() -> None:
    assert KeyCheck() == KeyCheck(NOT_READ, "", NOT_READ, ())
    assert not KeyCheck().read
    assert KeyCheck(signer=NAMED, signer_name="owner").read
    assert KeyCheck(form=BYTES, carried_by=("sig",)).read


# --- The signer is named ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "name"),
    [
        ("require(ECDSA.recover(h, sig) == owner);", "owner"),
        ("require(owner == ECDSA.recover(h, sig));", "owner"),
        ('require(ECDSA.recover(h, sig) == owner, "bad");', "owner"),
        ("assert(ecrecover(h, v, r, s) == owner);", "owner"),
        ("return ECDSA.recover(h, sig) == owner;", "owner"),
        ("if (ECDSA.recover(h, sig) != owner) revert Bad();", "owner"),
        ("if (ECDSA.recover(h, sig) != owner) { revert Bad(); }", "owner"),
        ("if (owner != ECDSA.recover(h, sig)) return false;", "owner"),
        ("if (ok) { x = 1; } else if (ECDSA.recover(h, sig) != owner) revert Bad();", "owner"),
        ("require(ECDSA.recover(h, sig) == req.from);", "req.from"),
        ("require(ECDSA.recover(h, sig) == msg.sender);", "msg.sender"),
        ("require(ECDSA.recover(h, sig) == req . from);", "req.from"),
    ],
)
def test_a_recovery_required_to_equal_a_name_names_its_signer(body: str, name: str) -> None:
    assert _signer(body) == (NAMED, name)


@pytest.mark.parametrize(
    "body",
    [
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        "address signer = ecrecover(h, v, r, s);\nrequire(owner == signer);",
        "address signer = ECDSA.recover(h, sig);\nif (signer != owner) revert Bad();",
        "address signer = ECDSA.recover(h, sig);\nif (signer != owner) {\n    revert Bad();\n}",
        "address signer = ECDSA.recover(h, sig);\nreturn signer == owner;",
        "address signer = ECDSA.recover(h, sig);\nreturn nonce == n && signer == owner;",
        "address signer;\nsigner = ECDSA.recover(h, sig);\nrequire(signer == owner);",
        "(address signer, , ) = ECDSA.tryRecover(h, sig);\nrequire(signer == owner);",
        "(address signer, uint8 e) = ECDSA.tryRecover(h, sig);\nrequire(signer == owner);",
        "address signer = h.recover(sig);\nrequire(signer == owner);",
        "address signer = _hash(h).recover(sig);\nrequire(signer == owner);",
        "address signer = h.toEthSignedMessageHash().recover(sig);\nrequire(signer == owner);",
        "address signer = _hash(\n    h\n).recover(sig);\nrequire(signer == owner);",
    ],
)
def test_a_recovery_kept_in_a_local_names_its_signer_where_the_local_must_equal_one(
    body: str,
) -> None:
    assert _signer(body) == (NAMED, "owner")


@pytest.mark.parametrize(
    "body",
    [
        "address signer = ECDSA.recover(h, sig);\n"
        "require(signer != address(0));\nrequire(signer == owner);",
        "address signer = ECDSA.recover(h, sig);\n"
        "require(signer != address(0) && signer == owner);",
        "address signer = ECDSA.recover(h, sig);\n"
        "if (signer == address(0)) revert Bad();\nrequire(signer == owner);",
        "address signer = ECDSA.recover(h, sig);\n"
        "require(address(0) != signer);\nrequire(signer == owner);",
        "address signer = ECDSA.recover(h, sig);\n"
        "require(signer != address(0x0));\nrequire(signer == owner);",
    ],
)
def test_a_comparison_with_the_zero_address_names_nobody_and_hides_nothing(body: str) -> None:
    assert _signer(body) == (NAMED, "owner")


def test_a_name_is_reported_with_the_error_it_is_passed_to() -> None:
    body = (
        "address signer = ECDSA.recover(h, v, r, s);\n"
        "if (signer != owner) {\n    revert ERC2612InvalidSigner(signer, owner);\n}"
    )
    assert _signer(body) == (NAMED, "owner")


# --- The signer is known from the signature alone --------------------------------------


@pytest.mark.parametrize(
    ("body", "table"),
    [
        ("address signer = ecrecover(h, v, r, s);\no = s_oracles[signer];", "s_oracles"),
        ("address signer = ECDSA.recover(h, sig);\nrequire(isSigner[signer]);", "isSigner"),
        ("address signer = ECDSA.recover(h, sig);\no = config.oracles[signer];", "config.oracles"),
        ("address signer = ECDSA.recover(h, sig);\no = table[ signer ];", "table"),
        ("require(isSigner[ECDSA.recover(h, sig)]);", "isSigner"),
        ("o = s_oracles[ecrecover(h, v, r, s)];", "s_oracles"),
        ("o = s_oracles[_hash(h).recover(sig)];", "s_oracles"),
        ("address signer = ECDSA.recover(h, sig);\nrequire(roles[ADMIN][signer]);", ""),
        (
            "address signer = ECDSA.recover(h, sig);\n"
            "require(signer != address(0));\nrequire(isSigner[signer]);",
            "isSigner",
        ),
        (
            "address signer = ECDSA.recover(h, sig);\n"
            "require(isSigner[signer]);\nrequire(nonces[signer] == n);",
            "isSigner",
        ),
    ],
)
def test_a_recovered_address_that_is_looked_up_is_known_from_the_signature(
    body: str, table: str
) -> None:
    assert _signer(body) == (FROM_SIGNATURE, table)


@pytest.mark.parametrize(
    "refusal",
    ["require(signer != last);", "if (signer == last) revert Duplicate();"],
)
def test_a_refusal_names_nobody(refusal: str) -> None:
    looked_up = f"address signer = ECDSA.recover(h, sig);\n{refusal}\nrequire(isSigner[signer]);"
    assert _signer(looked_up) == (FROM_SIGNATURE, "isSigner")
    alone = f"address signer = ECDSA.recover(h, sig);\n{refusal}"
    assert _signer(alone) == (NOT_READ, "")


# --- What is not read about the signer -------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # Compared with something that is not a plain name.
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == validators[i]);",
        "address signer = ECDSA.recover(h, sig);\nrequire(validators[i] == signer);",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner());",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer != address(this));",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == a.b().c);",
        "require(ECDSA.recover(h, sig) == validators[i]);",
        "require(ECDSA.recover(h, sig) != address(0));",
        "require(address(0) != ECDSA.recover(h, sig));",
        # A comparison that is not a requirement, or whose statement is not read.
        "address signer = ECDSA.recover(h, sig);\nrequire(signer != owner);",
        "address signer = ECDSA.recover(h, sig);\nif (signer == owner) revert Bad();",
        "address signer = ECDSA.recover(h, sig);\nif (signer != owner) { count++; }",
        "address signer = ECDSA.recover(h, sig);\nif (signer == owner) { ok = true; }",
        "address signer = ECDSA.recover(h, sig);\nbool ok = signer == owner;",
        "address signer = ECDSA.recover(h, sig);\nok = signer == owner;",
        "address signer = ECDSA.recover(h, sig);\nwhile (signer != owner) { i++; }",
        "address signer = ECDSA.recover(h, sig);\nemit Seen(signer == owner);",
        "require(ECDSA.recover(h, sig) != owner);",
        "if (ECDSA.recover(h, sig) == owner) revert Bad();",
        "if (ECDSA.recover(h, sig) != owner) count++;",
        "bool ok = ECDSA.recover(h, sig) == owner;",
        # Named and looked up, or two names.
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\nused[signer] = true;",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner || signer == admin);",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);\n"
        "require(signer == admin);",
        # Used in another way only.
        "address signer = ECDSA.recover(h, sig);\nrequire(isOwner(signer));",
        "address signer = ECDSA.recover(h, sig);\nreturn signer;",
        "return ECDSA.recover(h, sig);",
        "ECDSA.recover(h, sig);",
        "require(isOwner(ECDSA.recover(h, sig)));",
        "address signer = ECDSA.recover(h, sig);\nrequire(signer.code.length == 0);",
        # A list of one is not a look-up.
        "address signer = ECDSA.recover(h, sig);\naddress[1] memory a = [signer];",
        # The local does not keep one value, or is not a local.
        "address signer = ECDSA.recover(h, sig);\nsigner = owner;\nrequire(signer == owner);",
        "address signer;\nsigner = ECDSA.recover(h, sig);\nsigner = other;\n"
        "require(signer == owner);",
        "s.signer = ECDSA.recover(h, sig);\nrequire(s.signer == owner);",
        "address signer = ECDSA.recover(h, sig).other;\nrequire(signer == owner);",
        "address signer = pick(ECDSA.recover(h, sig));\nrequire(signer == owner);",
        "address signer = flag ? ECDSA.recover(h, sig) : owner;\nrequire(signer == owner);",
        "(bool ok, address signer) = ECDSA.tryRecover(h, sig);\nrequire(signer == owner);",
        # More than one recovery on the line.
        "require(ECDSA.recover(h, sig) == owner); require(ECDSA.recover(g, sig) == owner);",
    ],
)
def test_what_is_not_read_about_the_signer(body: str) -> None:
    assert _signer(body) == (NOT_READ, "")


def test_a_name_too_long_for_the_look_back_is_not_read() -> None:
    long_name = "a" * 400
    direct = f"require({long_name} == ECDSA.recover(h, sig));"
    assert _signer(direct) == (NOT_READ, "")
    table = f"o = {long_name}[ECDSA.recover(h, sig)];"
    assert _signer(table) == (FROM_SIGNATURE, "")


def test_a_statement_that_starts_too_far_back_is_not_read() -> None:
    padding = " && ok" * 400
    body = f"address signer = ECDSA.recover(h, sig);\nrequire(ok{padding} && signer == owner);"
    assert _signer(body) == (NOT_READ, "")


def test_a_receiver_with_too_many_members_is_not_read() -> None:
    chain = ".next()" * 9
    body = f"address signer = h{chain}.recover(sig);\nrequire(signer == owner);"
    assert _signer(body) == (NOT_READ, "")
    short = ".next()" * 7
    body = f"address signer = h{short}.recover(sig);\nrequire(signer == owner);"
    assert _signer(body) == (NAMED, "owner")


def test_a_use_in_another_function_is_not_counted() -> None:
    source = (
        "contract C {\n"
        "    function f(bytes32 h, bytes memory sig, address owner) external {\n"
        "        address signer = ECDSA.recover(h, sig);\n"
        "        require(signer == owner);\n"
        "    }\n"
        "    function g(address signer) external {\n"
        "        used[signer] = true;\n"
        "        require(signer == admin);\n"
        "    }\n"
        "}\n"
    )
    assert _read_in(source).signer == NAMED


# --- How the signature reaches the function --------------------------------------------


@pytest.mark.parametrize(
    ("body", "parameters", "carried"),
    [
        ("ECDSA.recover(h, sig);", "bytes32 h, bytes memory sig", ("sig",)),
        ("ECDSA.recover(h, sig);", "bytes32 h, bytes calldata sig", ("sig",)),
        ("ECDSA.recover(h, sig);", "bytes32 h, bytes sig", ("sig",)),
        ("ECDSA.tryRecover(h, sig);", "bytes32 h, bytes memory sig", ("sig",)),
        ("ECDSA.recoverCalldata(h, sig);", "bytes32 h, bytes calldata sig", ("sig",)),
        ("h.recover(sig);", "bytes32 h, bytes memory sig", ("sig",)),
        ("_hash(h).recover( _signature );", "bytes32 h, bytes memory _signature", ("_signature",)),
        ("ECDSA.recover(keccak256(data), sig);", "bytes data, bytes memory sig", ("sig",)),
    ],
)
def test_a_bytes_parameter_given_to_the_recovery_is_read_as_bytes(
    body: str, parameters: str, carried: tuple[str, ...]
) -> None:
    assert _form(body, parameters=parameters) == (BYTES, carried)


@pytest.mark.parametrize(
    ("body", "parameters", "carried"),
    [
        ("ecrecover(h, v, r, s);", "bytes32 h, uint8 v, bytes32 r, bytes32 s", ("r", "s")),
        ("ECDSA.recover(h, v, r, s);", "bytes32 h, uint8 v, bytes32 r, bytes32 s", ("r", "s")),
        ("ECDSA.recover(h, r, vs);", "bytes32 h, bytes32 r, bytes32 vs", ("r", "vs")),
        ("h.recover(v, r, s);", "bytes32 h, uint8 v, bytes32 r, bytes32 s", ("r", "s")),
        ("ECDSA.tryRecover(h, v, r, s);", "bytes32 h, uint8 v, bytes32 r, bytes32 s", ("r", "s")),
        (
            "ecrecover(h, uint8(rawVs[i]) + 27, rs[i], ss[i]);",
            "bytes32 h, bytes32[] calldata rs, bytes32[] calldata ss, bytes32 rawVs",
            ("rs", "ss"),
        ),
        ("ecrecover(h, 27, parts[0], parts[1]);", "bytes32 h, bytes32[2] memory parts", ("parts",)),
        ("ecrecover(h, v, r, s);", "bytes32 h, uint8 v, bytes32 r, bytes32 s, uint x", ("r", "s")),
    ],
)
def test_values_given_to_the_recovery_from_the_parameters_are_read_as_fixed(
    body: str, parameters: str, carried: tuple[str, ...]
) -> None:
    assert _form(body, parameters=parameters) == (FIXED_VALUES, carried)


@pytest.mark.parametrize("header", ["external", "public", "external view returns (bool)", ""])
def test_the_form_is_read_for_a_function_that_can_be_called_from_outside(header: str) -> None:
    assert _form("ECDSA.recover(h, sig);", header=header) == (BYTES, ("sig",))


@pytest.mark.parametrize(
    "shape",
    [
        {"header": "internal"},
        {"header": "private"},
        {"header": "internal view returns (bool)"},
        {"container": "library L"},
        {"container": "library L", "header": "public"},
        {"container": "interface I"},
    ],
)
def test_the_form_is_not_read_for_a_function_that_cannot_be_called_directly(
    shape: dict[str, str],
) -> None:
    assert _form("ECDSA.recover(h, sig);", **shape) == (NOT_READ, ())
    assert _form("ecrecover(h, v, r, s);", **shape) == (NOT_READ, ())


def test_the_form_is_not_read_at_file_level_or_in_a_modifier() -> None:
    file_level = "function f(bytes32 h, bytes memory sig) {\n    ECDSA.recover(h, sig);\n}\n"
    assert _read_in(file_level).form == NOT_READ
    modifier = (
        "contract C {\n    modifier m(bytes32 h, bytes memory sig) {\n"
        "        ECDSA.recover(h, sig);\n        _;\n    }\n}\n"
    )
    assert _read_in(modifier).form == NOT_READ


@pytest.mark.parametrize(
    ("body", "parameters"),
    [
        # The values are not parameters of the function.
        ("(v, r, s) = split(sig);\necrecover(h, v, r, s);", "bytes32 h, bytes memory sig"),
        ("ecrecover(h, sig.v, sig.r, sig.s);", "bytes32 h, Signature calldata sig"),
        ("ECDSA.recover(h, local);", "bytes32 h, bytes memory sig"),
        ("ECDSA.recover(h, abi.encodePacked(r, s, v));", PARAMETERS),
        ("ECDSA.recover(h, sig[0:65]);", PARAMETERS),
        ("ECDSA.recover(h, bytes(sig));", PARAMETERS),
        # They are parameters of another type.
        ("ecrecover(h, v, r, s);", "bytes32 h, uint8 v, uint256 r, uint256 s"),
        ("ecrecover(h, v, r, s);", "bytes32 h, uint8 v, bytes32 r, uint256 s"),
        ("ECDSA.recover(h, sig);", "bytes32 h, bytes32 sig"),
        ("ECDSA.recover(h, sig);", "bytes32 h, bytes[] memory sig"),
        ("ECDSA.recover(h, sig);", "bytes32 h, string memory sig"),
        ("ecrecover(h, v, rs[i], ss[i]);", "bytes32 h, uint8 v, bytes32 rs, bytes32 ss"),
        ("ecrecover(h, v, rs, ss);", "bytes32 h, uint8 v, bytes32[] rs, bytes32[] ss"),
        (
            "ecrecover(h, v, rs[i][j], ss[i][j]);",
            "bytes32 h, uint8 v, bytes32[][] rs, bytes32[][] ss",
        ),
        ("ecrecover(h, v, rs[i], ss[i]);", "bytes32 h, uint8 v, bytes[] rs, bytes[] ss"),
        # The call is not one whose arguments are known, or has another number of them.
        ("recoverSigner(h, sig);", PARAMETERS),
        ("ECDSA.recoverTyped(h, sig);", PARAMETERS),
        ("ECDSA.recover(h, x, sig);", PARAMETERS + ", uint x"),
        ("ECDSA.recover(h, v, r, s, sig);", PARAMETERS),
        ("ecrecover(r, s);", PARAMETERS),
        ("ECDSA.recover();", PARAMETERS),
        # A parameter without a name, and a name two parameters share.
        ("ECDSA.recover(h, sig);", "bytes32 h, bytes memory"),
        ("ECDSA.recover(h, sig);", "bytes sig, bytes32 sig"),
        ("ECDSA.recover(h, sig);", ""),
    ],
)
def test_what_is_not_read_about_the_form(body: str, parameters: str) -> None:
    assert _form(body, parameters=parameters) == (NOT_READ, ())


def test_an_argument_or_a_parameter_too_long_to_be_a_name_is_not_read() -> None:
    long_name = "s" * (MAX_EXPRESSION_CHARS + 1)
    assert _form(f"ECDSA.recover(h, {long_name});", parameters=f"bytes32 h, bytes {long_name}") == (
        NOT_READ,
        (),
    )
    spaced = " " * MAX_EXPRESSION_CHARS
    assert _form("ECDSA.recover(h, sig);", parameters=f"bytes32 h, bytes {spaced} sig") == (
        NOT_READ,
        (),
    )


def test_the_two_are_read_apart() -> None:
    named_only = _read("require(ECDSA.recover(h, sig) == owner);", header="internal")
    assert named_only == KeyCheck(NAMED, "owner", NOT_READ, ())
    form_only = _read("return ECDSA.recover(h, sig);")
    assert form_only == KeyCheck(NOT_READ, "", BYTES, ("sig",))
    both = _read("address a = ecrecover(h, v, r, s);\no = table[a];")
    assert both == KeyCheck(FROM_SIGNATURE, "table", FIXED_VALUES, ("r", "s"))


# --- Limits and hostile source ---------------------------------------------------------


def test_a_line_outside_the_function_it_is_read_for_is_not_read() -> None:
    source = _source("require(ECDSA.recover(h, sig) == owner);") + _source(
        "x = 1;", container="contract D"
    )
    functions = find_functions(source)
    starts = line_starts(source)
    line = next(i for i, start in enumerate(starts) if "recover" in source[start : start + 80])
    span = (starts[line], starts[line + 1] - 1)
    assert KeyCheckReader(source).read(functions[0], *span).signer == NAMED
    assert KeyCheckReader(source).read(functions[1], *span) == KeyCheck()


def test_a_call_longer_than_the_span_that_is_read_is_not_read() -> None:
    padding = "1 + " * (MAX_CALL_SPAN // 4 + 1)
    assert _read(f"require(ECDSA.recover(h, {padding}sig) == owner);") == KeyCheck()


def test_nothing_is_read_once_the_budget_is_used_up(monkeypatch: pytest.MonkeyPatch) -> None:
    source = _source("address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);")
    assert _read_in(source) == KeyCheck(NAMED, "owner", BYTES, ("sig",), "h", True, False)
    monkeypatch.setattr(key_check, "SCAN_FIXED", 0)
    monkeypatch.setattr(key_check, "SCAN_FACTOR", 0)
    assert _read_in(source) == KeyCheck()


def test_a_budget_that_covers_the_line_and_not_the_function_reads_no_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filler = "\n".join(f"x{i} = {i};" for i in range(400))
    source = _source(
        f"address signer = ECDSA.recover(h, sig);\n{filler}\nrequire(signer == owner);"
    )
    assert _read_in(source).signer == NAMED
    monkeypatch.setattr(key_check, "SCAN_FACTOR", 0)
    monkeypatch.setattr(key_check, "SCAN_FIXED", 3000)
    check = _read_in(source)
    assert check.signer == NOT_READ
    assert check.form == BYTES


def test_one_reader_stops_reading_when_its_budget_is_used_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _source("address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);")
    monkeypatch.setattr(key_check, "SCAN_FACTOR", 0)
    monkeypatch.setattr(key_check, "SCAN_FIXED", 20_000)
    reader = KeyCheckReader(source)
    read = [_read_in(source, reader).signer for _ in range(40)]
    assert read[0] == NAMED
    assert read[-1] == NOT_READ
    assert read == sorted(read, key=lambda value: value == NOT_READ)


def test_many_recoveries_in_one_long_function_stay_inside_the_time_budget() -> None:
    lines = "\n".join(
        f"address s{i} = ecrecover(h, v, r, s);\nrequire(s{i} == owner);" for i in range(400)
    )
    filler = "\n".join(f"y{i} = table[other{i}] == limit{i};" for i in range(4000))
    source = _source(f"{lines}\n{filler}")
    started = time.perf_counter()
    findings = scan_solidity_source(source)
    assert time.perf_counter() - started < TIME_BUDGET_SECONDS
    assert len(findings) == 400
    assert findings[0]["expected_signer"] == NAMED
    assert findings[-1]["expected_signer"] == NOT_READ


@pytest.mark.parametrize(
    "body",
    [
        "require(ECDSA.recover(h, sig == owner;",
        "require(ECDSA.recover(h, sig] == owner);",
        "require(ECDSA.recover(h, sig) == " + "(" * 5000 + "owner);",
        "address signer = " + "a." * 5000 + "recover(sig);",
        "address signer = " + "(" * 5000 + "h" + ")" * 5000 + ".recover(sig);",
        "require(ECDSA.recover(" + "[" * 5000 + ") == owner);",
        "o = t[" * 2000 + "ECDSA.recover(h, sig)" + "]" * 2000 + ";",
        "require(" + "x == " * 20000 + "ECDSA.recover(h, sig));",
        "}}}}}} require(ECDSA.recover(h, sig) == owner); {{{{{{",
        "\x00\x01 require(ECDSA.recover(h, sig) == \u202eowner);",
    ],
)
def test_hostile_text_around_a_recovery_is_read_without_error_and_in_time(body: str) -> None:
    started = time.perf_counter()
    findings = scan_solidity_source(_source(body))
    assert time.perf_counter() - started < TIME_BUDGET_SECONDS
    for finding in findings:
        assert finding["expected_signer"] in SIGNER_VALUES
        assert finding["signature_form"] in FORM_VALUES
        assert len(str(finding["key_check_note"])) <= MAX_KEY_CHECK_NOTE_CHARS


# --- The note --------------------------------------------------------------------------


def _note(check: KeyCheck, name: str = "verify") -> str:
    source = f"contract C {{\n    function {name}() external {{\n    }}\n}}\n"
    return _key_note(check, find_functions(source)[0])


NAMED_SENTENCE = (
    "Function verify requires the recovered address to equal req.from, so the code names the "
    "signer it expects."
)
LOOKED_UP_SENTENCE = (
    "Function verify looks the recovered address up in s_oracles and requires it to equal no "
    "name, so only the signature says who signed."
)
ASK_SENTENCE = "To accept a contract signer, this check can ask req.from through ERC-1271"


@pytest.mark.parametrize(
    ("check", "note"),
    [
        (
            KeyCheck(NAMED, "req.from", BYTES, ("signature",)),
            f"{NAMED_SENTENCE} It takes the signature as bytes (signature), which can be of any "
            f"length. {ASK_SENTENCE} with the parameters the function already has.",
        ),
        (
            KeyCheck(NAMED, "req.from", FIXED_VALUES, ("r", "s")),
            f"{NAMED_SENTENCE} It takes the signature as 32-byte values (r, s), so a call to it "
            f"cannot carry a longer signature. {ASK_SENTENCE}, but the function first needs a "
            "parameter that carries a signature of any length.",
        ),
        (
            KeyCheck(NAMED, "req.from"),
            f"{NAMED_SENTENCE} {ASK_SENTENCE}. How the signature reaches the function was not "
            "read.",
        ),
        (
            KeyCheck(FROM_SIGNATURE, "s_oracles", BYTES, ("sig",)),
            f"{LOOKED_UP_SENTENCE} It takes the signature as bytes (sig), which can be of any "
            "length. To accept a contract signer, a call first has to say who the signer is: "
            "there is no address to ask through ERC-1271. The bytes the function already takes "
            "could carry the signer's address.",
        ),
        (
            KeyCheck(FROM_SIGNATURE, "s_oracles", FIXED_VALUES, ("rs", "ss")),
            f"{LOOKED_UP_SENTENCE} It takes the signature as 32-byte values (rs, ss), so a call "
            "to it cannot carry a longer signature. To accept a contract signer, a call has to "
            "say who the signer is and carry a signature of any length. Neither fits in the "
            "parameters the function has.",
        ),
        (
            KeyCheck(FROM_SIGNATURE, "s_oracles"),
            f"{LOOKED_UP_SENTENCE} To accept a contract signer, a call first has to say who the "
            "signer is: there is no address to ask through ERC-1271.",
        ),
        (
            KeyCheck(FROM_SIGNATURE, ""),
            "Function verify looks the recovered address up and requires it to equal no name, "
            "so only the signature says who signed. To accept a contract signer, a call first "
            "has to say who the signer is: there is no address to ask through ERC-1271.",
        ),
        (
            KeyCheck(form=BYTES, carried_by=("sig",)),
            "Function verify takes the signature as bytes (sig), which can be of any length. "
            "Whether the code names the signer it expects was not read.",
        ),
        (
            KeyCheck(form=FIXED_VALUES, carried_by=("r", "s")),
            "Function verify takes the signature as 32-byte values (r, s), so a call to it "
            "cannot carry a longer signature. To accept a contract signer, the function needs a "
            "parameter that carries a signature of any length. Whether the code names the "
            "signer it expects was not read.",
        ),
    ],
)
def test_the_note_says_what_was_read_and_what_a_contract_signer_would_need(
    check: KeyCheck, note: str
) -> None:
    assert _note(check) == note


def test_every_pair_of_values_that_is_read_has_a_note() -> None:
    for signer in SIGNER_VALUES:
        for form in FORM_VALUES:
            check = KeyCheck(signer, "name", form, ("a", "b"))
            if check.read:
                note = _note(check)
                assert note.endswith(".")
                assert 0 < len(note) <= MAX_KEY_CHECK_NOTE_CHARS


def test_long_names_are_cut_in_the_note() -> None:
    long_name = "n" * (MAX_NOTE_NAME_CHARS + 1)
    note = _note(KeyCheck(NAMED, long_name, BYTES, (long_name,)), name=long_name)
    cut = "n" * MAX_NOTE_NAME_CHARS + "..."
    assert long_name not in note
    assert note.count(cut) == 4
    assert len(note) <= MAX_KEY_CHECK_NOTE_CHARS


def test_a_note_that_would_be_too_long_keeps_what_a_contract_signer_would_need() -> None:
    longest = "n" * MAX_NOTE_NAME_CHARS
    dotted = ".".join([longest] * 12)
    check = KeyCheck(
        FROM_SIGNATURE, longest, FIXED_VALUES, tuple(f"{longest[:-2]}{i:02}" for i in range(8))
    )
    note = _note(check, name=longest)
    assert len(note) <= MAX_KEY_CHECK_NOTE_CHARS
    assert note.startswith(f"Function {longest} looks the recovered address up")
    assert "32-byte values" not in note
    assert note.endswith("Neither fits in the parameters the function has.")
    assert len(_note(KeyCheck(NAMED, dotted, BYTES, ("sig",)), name=longest)) <= (
        MAX_KEY_CHECK_NOTE_CHARS
    )


# --- The scan --------------------------------------------------------------------------


def test_a_key_only_finding_of_a_scan_carries_the_two_values_and_the_note() -> None:
    source = _source("address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);")
    (finding,) = scan_solidity_source(source)
    assert finding["signer_support"] == KEY_ONLY
    assert finding["expected_signer"] == NAMED
    assert finding["signature_form"] == BYTES
    assert finding["key_check_note"] == (
        "Function f requires the recovered address to equal owner, so the code names the "
        "signer it expects. It takes the signature as bytes (sig), which can be of any length. "
        "To accept a contract signer, this check can ask owner through ERC-1271 with the "
        "parameters the function already has."
    )


def test_a_key_only_finding_with_nothing_read_has_no_note() -> None:
    source = _source("use(ECDSA.recover(h, local));")
    assert _scanned(source) == [(NOT_READ, NOT_READ, "")]


def test_the_signer_answer_and_its_note_are_what_they_were() -> None:
    source = _source("address signer = ECDSA.recover(h, sig);\nrequire(signer == owner);")
    (finding,) = scan_solidity_source(source)
    assert finding["signer_note"] == (
        "Recovers the signer of a secp256k1 signature. Function f reaches this line and no "
        "ERC-1271 check: a contract account cannot be the signer this line recovers."
    )
    assert finding["signer_order"] == NOT_READ


def test_a_recovery_beside_an_erc1271_check_is_not_read() -> None:
    body = (
        "if (owner.code.length > 0) {\n"
        "    require(IERC1271(owner).isValidSignature(h, sig) == MAGIC);\n"
        "} else {\n"
        "    require(ECDSA.recover(h, sig) == owner);\n"
        "}"
    )
    findings = scan_solidity_source(_source(body))
    assert [finding["signer_support"] for finding in findings] == ["KEY_OR_CONTRACT"] * 2
    assert _scanned(_source(body)) == [(NOT_READ, NOT_READ, "")] * 2


def test_a_recovery_no_entry_point_reaches_is_not_read() -> None:
    source = _source("require(ECDSA.recover(h, sig) == owner);", container="library L")
    (finding,) = scan_solidity_source(source)
    assert finding["signer_support"] == "CALLERS_UNKNOWN"
    assert _scanned(source) == [(NOT_READ, NOT_READ, "")]


def test_a_check_made_with_point_arithmetic_is_not_read() -> None:
    source = (
        "contract C {\n"
        "    function verify(uint256 px, uint256 e, uint256 s, address r) external pure {\n"
        "        bytes32 sp = bytes32(Q - mulmod(s, px, Q));\n"
        "        bytes32 ep = bytes32(Q - mulmod(e, px, Q));\n"
        "        address recovered = ecrecover(sp, 27, bytes32(px), ep);\n"
        "        require(recovered == r);\n"
        "    }\n"
        "}\n"
    )
    (finding,) = scan_solidity_source(source)
    assert str(finding["signer_note"]).startswith("Checks an equation on a secp256k1 key")
    assert finding["signer_support"] == KEY_ONLY
    assert _scanned(source) == [(NOT_READ, NOT_READ, "")]
    # The same lines are read when the reader is asked directly, which is why the scan must not ask.
    assert _read_in(source).signer == NAMED


def test_findings_that_recover_no_key_are_not_read() -> None:
    source = (
        "contract C {\n"
        "    function f(address token, address o, uint8 v, bytes32 r, bytes32 s) external {\n"
        "        IERC20Permit(token).permit(o, address(this), 1, 2, v, r, s);\n"
        "        require(SignatureChecker.isValidSignatureNow(o, r, abi.encodePacked(r, s, v)));\n"
        "    }\n"
        "}\n"
    )
    findings = scan_solidity_source(source)
    assert len(findings) == 2
    assert _scanned(source) == [(NOT_READ, NOT_READ, "")] * 2


def test_each_finding_of_a_function_is_read_for_its_own_line() -> None:
    body = (
        "address a = ECDSA.recover(h, sig);\nrequire(a == owner);\n"
        "address b = ecrecover(h, v, r, s);\no = table[b];"
    )
    assert [(signer, form) for signer, form, _note_text in _scanned(_source(body))] == [
        (NAMED, BYTES),
        (FROM_SIGNATURE, FIXED_VALUES),
    ]


def test_a_recovery_named_in_a_comment_or_a_string_is_not_read() -> None:
    body = (
        'string memory x = "require(ECDSA.recover(h, sig) == owner);";\n'
        "// require(ECDSA.recover(h, sig) == owner);\n"
        "address signer = ECDSA.recover(h, sig); // require(signer == owner);\n"
        "o = table[signer];"
    )
    source = _source(body)
    assert "owner);" not in prepare_source_for_scan(source).split("ECDSA.recover(h, sig);")[1]
    assert [(signer, form) for signer, form, _n in _scanned(source)] == [(FROM_SIGNATURE, BYTES)]


def test_a_deployed_set_carries_the_key_check_of_its_findings() -> None:
    sources = {
        "C.sol": _source("address signer = _recover(h, sig);\nrequire(signer == owner);").replace(
            "}\n}\n",
            "}\n    function _recover(bytes32 h, bytes memory sig) internal pure "
            "returns (address) {\n        address signer = ECDSA.recover(h, sig);\n"
            "        require(signer == admin);\n        return signer;\n    }\n}\n",
        )
    }
    scan = scan_deployed_source_set(sources, "C")
    assert scan.contract_found
    (finding,) = scan.findings
    assert finding["signer_support"] == KEY_ONLY
    assert finding["expected_signer"] == NAMED
    assert finding["signature_form"] == NOT_READ
    assert str(finding["key_check_note"]).startswith(
        "Function _recover requires the recovered address to equal admin"
    )


def test_a_deployed_set_carries_the_form_of_a_recovery_in_an_entry_function() -> None:
    sources = {"C.sol": _source("require(ECDSA.recover(h, sig) == owner);")}
    scan = scan_deployed_source_set(sources, "C")
    assert scan.contract_found
    (finding,) = scan.findings
    assert finding["signer_support"] == KEY_ONLY
    assert (finding["expected_signer"], finding["signature_form"]) == (NAMED, BYTES)
    assert "takes the signature as bytes (sig)" in str(finding["key_check_note"])


def test_the_answer_of_the_signer_module_has_nothing_read_unless_it_says_so() -> None:
    answer = SignerAnswer(KEY_ONLY, "Why.")
    assert (answer.expected_signer, answer.signature_form, answer.key_note) == (
        NOT_READ,
        NOT_READ,
        "",
    )


# --- The tracked sources ---------------------------------------------------------------


def _tracked_file(folder: str, name: str) -> Path:
    (path,) = [found for found in sorted(SOURCES.rglob(name)) if folder in found.parts]
    return path


@pytest.mark.parametrize(
    ("folder", "name", "line", "expected"),
    [
        ("thirdweb-contracts", "Forwarder.sol", 47, (NAMED, BYTES)),
        ("openzeppelin-contracts", "ERC20Permit.sol", 61, (NAMED, FIXED_VALUES)),
        ("chainlink-evm", "OCR2Base.sol", 328, (FROM_SIGNATURE, FIXED_VALUES)),
        ("hyperlane-monorepo", "ValidatorAnnounce.sol", 74, (NAMED, BYTES)),
        ("chainlink-evm", "Verifier.sol", 259, (FROM_SIGNATURE, NOT_READ)),
        ("eas-contracts", "EIP712Proxy.sol", 388, (NAMED, NOT_READ)),
        ("eas-contracts", "EIP712Proxy.sol", 429, (NAMED, NOT_READ)),
        ("thirdweb-contracts", "Account.sol", 76, (FROM_SIGNATURE, BYTES)),
        ("hyperlane-monorepo", "AbstractWeightedMultisigIsm.sol", 73, (NOT_READ, NOT_READ)),
        ("thirdweb-contracts", "SignatureMintERC20.sol", 52, (NOT_READ, NOT_READ)),
        ("solady", "ERC20.sol", 448, (NOT_READ, NOT_READ)),
    ],
)
def test_the_key_only_findings_of_the_tracked_sources(
    folder: str, name: str, line: int, expected: tuple[str, str]
) -> None:
    by_line = {
        int(finding["line_number"]): finding
        for finding in scan_solidity_file(str(_tracked_file(folder, name)))
    }
    finding = by_line[line]
    assert finding["signer_support"] == KEY_ONLY
    assert (finding["expected_signer"], finding["signature_form"]) == expected
    assert bool(finding["key_check_note"]) == (expected != (NOT_READ, NOT_READ))


@pytest.mark.parametrize(
    ("folder", "name", "line", "names"),
    [
        ("thirdweb-contracts", "Forwarder.sol", 47, ("req.from", "signature")),
        ("openzeppelin-contracts", "ERC20Permit.sol", 61, ("owner", "(r, s)")),
        ("chainlink-evm", "OCR2Base.sol", 328, ("s_oracles", "(rs, ss)")),
        ("hyperlane-monorepo", "ValidatorAnnounce.sol", 74, ("_validator", "(_signature)")),
        ("chainlink-evm", "Verifier.sol", 259, ("config.oracles",)),
        ("eas-contracts", "EIP712Proxy.sol", 388, ("request.attester",)),
        ("eas-contracts", "EIP712Proxy.sol", 429, ("request.revoker",)),
    ],
)
def test_the_names_in_a_tracked_note_are_on_the_lines_of_its_function(
    folder: str, name: str, line: int, names: tuple[str, ...]
) -> None:
    path = _tracked_file(folder, name)
    by_line = {int(f["line_number"]): f for f in scan_solidity_file(str(path))}
    note = str(by_line[line]["key_check_note"])
    text = path.read_text(encoding="utf-8")
    for quoted in names:
        assert quoted in note
        for word in re.findall(r"[A-Za-z_][\w.]*", quoted):
            assert word in text


def test_every_tracked_and_golden_finding_that_is_not_key_only_has_nothing_read() -> None:
    seen = 0
    read = 0
    for path in [*sorted(SOURCES.rglob("*.sol")), *sorted(GOLDEN.rglob("*.sol"))]:
        for finding in scan_solidity_file(str(path)):
            seen += 1
            assert finding["expected_signer"] in SIGNER_VALUES
            assert finding["signature_form"] in FORM_VALUES
            assert len(str(finding["key_check_note"])) <= MAX_KEY_CHECK_NOTE_CHARS
            unread = (finding["expected_signer"], finding["signature_form"]) == (NOT_READ, NOT_READ)
            assert bool(finding["key_check_note"]) != unread
            if finding["signer_support"] != KEY_ONLY:
                assert unread, (path.name, finding["line_number"])
            read += not unread
    assert seen > 50
    assert read >= 8


def test_the_published_index_holds_the_notes_a_scan_gives_now() -> None:
    index = json.loads(
        (REPO_ROOT / "website" / "data" / "findings_index.json").read_text(encoding="utf-8")
    )
    stored = {
        finding["finding_id"]: finding
        for entry in index["entries"]
        for finding in entry["findings"]
    }
    assert len(stored) == 45
    noted = {key: value for key, value in stored.items() if value["key_check_note"]}
    assert sorted(f"{v['file_path']}:{v['line_number']}" for v in noted.values()) == [
        "Account.sol:76",
        "EIP712Proxy.sol:388",
        "EIP712Proxy.sol:429",
        "ERC20Permit.sol:61",
        "Forwarder.sol:47",
        "OCR2Base.sol:328",
        "ValidatorAnnounce.sol:74",
        "Verifier.sol:259",
    ]
    for finding in stored.values():
        unread = (finding["expected_signer"], finding["signature_form"]) == (NOT_READ, NOT_READ)
        assert bool(finding["key_check_note"]) != unread


def test_the_published_samples_hold_the_notes_a_scan_gives_now() -> None:
    samples = json.loads(
        (REPO_ROOT / "website" / "data" / "sample_scans.json").read_text(encoding="utf-8")
    )
    noted = [
        (name, finding["line_number"], finding["expected_signer"], finding["signature_form"])
        for name, report in samples.items()
        for finding in report["findings"]
        if finding["key_check_note"]
    ]
    assert noted == [
        ("ERC20Permit.sol", 15, NOT_READ, BYTES),
        ("Forwarder.sol", 47, NAMED, BYTES),
        ("OCR2Base.sol", 328, FROM_SIGNATURE, FIXED_VALUES),
        ("ValidatorAnnounce.sol", 74, NAMED, BYTES),
    ]


# --- The boundary ----------------------------------------------------------------------


def test_the_module_imports_the_standard_library_and_the_scanner_only() -> None:
    path = REPO_ROOT / "src" / "scanner" / "key_check.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    assert roots - {"__future__"} <= {"re", "dataclasses", "scanner"}
    assert roots <= set(sys.stdlib_module_names) | {"scanner", "__future__"}


def test_the_browser_bundle_holds_the_module() -> None:
    bundle = json.loads(
        (REPO_ROOT / "website" / "data" / "scanner_bundle.json").read_text(encoding="utf-8")
    )
    text = json.dumps(bundle)
    assert "key_check.py" in text
    assert "class KeyCheckReader" in text
