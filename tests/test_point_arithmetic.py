"""``ecrecover`` used for arithmetic on a curve point is not a signature check (issue #179).

Chainlink's VRF coordinators multiply a secp256k1 point by calling ``ecrecover``
with numbers they worked out, and compare the address returned with the address
of the product they expect. Both calls were answered as key recoveries, so each
coordinator was reported as a contract whose every signature check needs a key.

``VRF_V2`` and ``VRF_V2_5`` below are reduced copies of the two libraries, which
differ in the names of their functions. No test makes a network call.
"""

from __future__ import annotations

import ast
import json
import time
from collections.abc import Mapping
from pathlib import Path

import pytest

from deployed.selection import SelectionEntry
from deployed.sourcify import Reply, contract_url
from deployed.survey import KeyOnlyScope, Status, Verdict, survey_address
from scanner import signer_support
from scanner.lexer import prepare_source_for_scan
from scanner.limits import MAX_EXPRESSION_CHARS
from scanner.point_arithmetic import FunctionWrites, does_point_arithmetic
from scanner.signer_support import (
    CONTRACT_ONLY,
    KEY_ONLY,
    KEY_OR_CONTRACT,
    NOT_APPLICABLE,
    NOT_ASSESSED,
    assess_signer_support,
)
from scanner.sink_scanner import scan_solidity_source
from scanner.source_set import scan_deployed_source_set

REPO_ROOT = Path(__file__).resolve().parents[1]
TIME_BUDGET_SECONDS = 5.0
HOSTILE_CHARS = 200_000

POINT_NOTE = (
    "Calls ecrecover to do arithmetic on a secp256k1 point: its hash is zero, or its hash "
    "or s is worked out with mulmod and not read from a signature. No account's signature "
    "is checked on this line."
)

# --- The two libraries that were misread ----------------------------------------------------------

_VRF = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

contract VRF {
  uint256 private constant GROUP_ORDER =
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

  function ecmulVerify(
    uint256[2] memory multiplicand,
    uint256 scalar,
    uint256[2] memory product
  ) internal pure returns (bool verifies) {
    require(scalar != 0, "zero scalar"); // Rules out an ecrecover failure case
    uint256 x = multiplicand[0]; // x ordinate of multiplicand
    uint8 v = multiplicand[1] % 2 == 0 ? 27 : 28; // parity of y ordinate
    // Point corresponding to address ecrecover(0, v, x, s=scalar*x) is scalar*multiplicand.
    bytes32 scalarTimesX = bytes32(mulmod(scalar, x, GROUP_ORDER));
    address actual = ecrecover(bytes32(0), v, bytes32(x), scalarTimesX);
    address expected = address(uint160(uint256(keccak256(abi.encodePacked(product)))));
    return (actual == expected);
  }

  function verifyLinearCombinationWithGenerator(
    uint256 c,
    uint256[2] memory p,
    uint256 s,
    address lcWitness
  ) internal pure returns (bool) {
    unchecked {
      require(lcWitness != address(0), "bad witness");
      uint8 v = (p[1] % 2 == 0) ? 27 : 28; // parity of y-ordinate of p
      bytes32 pseudoHash = bytes32(GROUP_ORDER - mulmod(p[0], s, GROUP_ORDER)); // -s*p[0]
      bytes32 pseudoSignature = bytes32(mulmod(c, p[0], GROUP_ORDER)); // c*p[0]
      // The point of the address ecrecover(-s*p[0],v,p[0],c*p[0]) returns is c*p+s*g.
      address computed = ecrecover(pseudoHash, v, bytes32(p[0]), pseudoSignature);
      return computed == lcWitness;
    }
  }

  function linearCombination(
    uint256 c,
    uint256[2] memory p1,
    uint256[2] memory cp1Witness,
    uint256 s,
    uint256[2] memory p2,
    uint256[2] memory sp2Witness
  ) internal pure returns (bool) {
    require(ecmulVerify(p1, c, cp1Witness), "First mul check failed");
    require(ecmulVerify(p2, s, sp2Witness), "Second mul check failed");
    return true;
  }

  function verifyVRFProof(
    uint256[2] memory pk,
    uint256[2] memory gamma,
    uint256 c,
    uint256 s,
    address uWitness,
    uint256[2] memory cGammaWitness,
    uint256[2] memory sHashWitness
  ) internal pure {
    require(verifyLinearCombinationWithGenerator(c, pk, s, uWitness), "addr(c*pk+s*g)!=_uWitness");
    require(linearCombination(c, gamma, cGammaWitness, s, pk, sHashWitness), "bad combination");
  }

  function randomValueFromVRFProof(
    uint256[2] memory pk,
    uint256[2] memory gamma,
    uint256 c,
    uint256 s,
    address uWitness,
    uint256[2] memory cGammaWitness,
    uint256[2] memory sHashWitness
  ) internal pure returns (uint256 output) {
    verifyVRFProof(pk, gamma, c, s, uWitness, cGammaWitness, sHashWitness);
    output = uint256(keccak256(abi.encode(gamma)));
  }
}
"""

_COORDINATOR = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "./VRF.sol";

contract VRFCoordinatorV2 is VRF {
  function fulfillRandomWords(
    uint256[2] memory pk,
    uint256[2] memory gamma,
    uint256 c,
    uint256 s,
    address uWitness,
    uint256[2] memory cGammaWitness,
    uint256[2] memory sHashWitness
  ) external returns (uint256) {
    return randomValueFromVRFProof(pk, gamma, c, s, uWitness, cGammaWitness, sHashWitness);
  }
}
"""

V2_5_NAMES = {
    "ecmulVerify": "_ecmulVerify",
    "verifyLinearCombinationWithGenerator": "_verifyLinearCombinationWithGenerator",
    "linearCombination": "_linearCombination",
    "verifyVRFProof": "_verifyVRFProof",
    "randomValueFromVRFProof": "_randomValueFromVRFProof",
}


def _renamed(source: str) -> str:
    for old, new in V2_5_NAMES.items():
        source = source.replace(f"{old}(", f"{new}(")
    return source.replace("VRFCoordinatorV2", "VRFCoordinatorV2_5")


VRF_V2 = {"src/v0.8/VRF.sol": _VRF, "src/v0.8/VRFCoordinatorV2.sol": _COORDINATOR}
VRF_V2_5 = {
    "src/v0.8/vrf/VRF.sol": _renamed(_VRF),
    "src/v0.8/vrf/dev/VRFCoordinatorV2_5.sol": _renamed(_COORDINATOR),
}
LIBRARIES = [
    pytest.param(VRF_V2, "VRFCoordinatorV2", id="v2"),
    pytest.param(VRF_V2_5, "VRFCoordinatorV2_5", id="v2.5"),
]


def _line_of(source: str, text: str) -> int:
    lines = [number for number, line in enumerate(source.split("\n"), start=1) if text in line]
    assert len(lines) == 1, (text, lines)
    return lines[0]


@pytest.mark.parametrize(("sources", "contract"), LIBRARIES)
def test_both_calls_of_the_library_are_answered_as_not_applicable(
    sources: dict[str, str], contract: str
) -> None:
    scan = scan_deployed_source_set(sources, contract)
    assert scan.contract_found is True
    library = next(text for name, text in sources.items() if name.endswith("VRF.sol"))
    assert [
        (int(item["line_number"]), item["matched_pattern"], item["signer_support"])
        for item in scan.findings
    ] == [
        (_line_of(library, "ecrecover(bytes32(0)"), "ecrecover", NOT_APPLICABLE),
        (_line_of(library, "ecrecover(pseudoHash"), "ecrecover", NOT_APPLICABLE),
    ]
    assert {item["signer_note"] for item in scan.findings} == {POINT_NOTE}


@pytest.mark.parametrize(("sources", "_contract"), LIBRARIES)
def test_the_library_on_its_own_is_answered_the_same(
    sources: dict[str, str], _contract: str
) -> None:
    library = next(text for name, text in sources.items() if name.endswith("VRF.sol"))
    findings = scan_solidity_source(library)
    assert [item["matched_pattern"] for item in findings] == ["ecrecover", "ecrecover"]
    assert [item["signer_support"] for item in findings] == [NOT_APPLICABLE, NOT_APPLICABLE]
    assert [item["signer_note"] for item in findings] == [POINT_NOTE, POINT_NOTE]


def test_the_lines_are_still_reported_as_ecrecover_findings() -> None:
    """They depend on secp256k1 all the same. Only the signer answer changes."""
    findings = scan_solidity_source(_VRF)
    assert len(findings) == 2
    assert all(item["matched_pattern"] == "ecrecover" for item in findings)
    assert "ecrecover(bytes32(0), v, bytes32(x), scalarTimesX)" in str(findings[0]["sink_line"])


TOP = "0x" + f"{1:040x}"
ENTRY = SelectionEntry(rank=1, address=TOP, transactions=10)


def _survey(sources: dict[str, str], contract: str) -> tuple[Verdict, KeyOnlyScope | None]:
    record = {
        "match": "exact_match",
        "chainId": "1",
        "address": TOP,
        "sources": {name: {"content": text} for name, text in sources.items()},
        "compilation": {
            "language": "Solidity",
            "name": contract,
            "fullyQualifiedName": f"{list(sources)[-1]}:{contract}",
            "compilerSettings": {"remappings": []},
        },
        "proxyResolution": {"isProxy": False, "proxyType": None, "implementations": []},
    }

    def get(url: str) -> Reply:
        assert url == contract_url(1, TOP)
        return Reply(status=200, body=json.dumps(record).encode("utf-8"))

    surveyed = survey_address(ENTRY, 1, get=get)
    assert surveyed.status == Status.SCANNED
    return surveyed.verdict, surveyed.key_only_scope


@pytest.mark.parametrize(("sources", "contract"), LIBRARIES)
def test_the_coordinator_is_no_longer_said_to_check_a_signature_with_a_key(
    sources: dict[str, str], contract: str
) -> None:
    assert _survey(sources, contract) == (Verdict.NO_SIGNATURE_CHECK, None)


def test_the_verdict_it_had_came_from_the_two_calls() -> None:
    """With a hash and an ``s`` that are not worked out, the same contract needs a key."""
    plain = _VRF.replace("ecrecover(bytes32(0), v, bytes32(x), scalarTimesX)", "address(0)")
    plain = plain.replace(
        "bytes32(GROUP_ORDER - mulmod(p[0], s, GROUP_ORDER))", "bytes32(p[1])"
    ).replace("bytes32(mulmod(c, p[0], GROUP_ORDER))", "bytes32(s)")
    sources = {"src/v0.8/VRF.sol": plain, "src/v0.8/VRFCoordinatorV2.sol": _COORDINATOR}
    assert _survey(sources, "VRFCoordinatorV2") == (
        Verdict.KEY_ONLY_PATH,
        KeyOnlyScope.EVERY_CHECK,
    )


# --- One call in one function ---------------------------------------------------------------------

HEAD = "function f(bytes32 h, uint8 v, bytes32 r, bytes32 s, uint256 a, uint256 b) external"


def _function(body: str, *, before: str = "", after: str = "", head: str = HEAD) -> str:
    return f"contract C {{\n{before}\n    {head} {{\n{body}\n    }}\n{after}\n}}\n"


def _support(source: str) -> list[str]:
    return [str(item["signer_support"]) for item in scan_solidity_source(source)]


def _one(body: str, **parts: str) -> str:
    supports = _support(_function(body, **parts))
    assert len(supports) == 1, supports
    return supports[0]


@pytest.mark.parametrize(
    "body",
    [
        # The hash is a literal zero.
        "address x = ecrecover(bytes32(0), v, r, s);",
        "address x = ecrecover(0, v, r, s);",
        "address x = ecrecover(0x0, v, r, s);",
        "address x = ecrecover(0x00, v, r, s);",
        "address x = ecrecover(bytes32(uint256(0)), v, r, s);",
        "address x = ecrecover(bytes32(uint(0)), v, r, s);",
        "address x = ecrecover( bytes32 ( 0 ) , v, r, s);",
        "address x = ecrecover(\n    bytes32(0),\n    v,\n    r,\n    s\n);",
        "address x = ecrecover(bytes32(0x" + "0" * 64 + "), v, r, s);",
        # The hash or s holds a mulmod call.
        "address x = ecrecover(h, v, r, bytes32(mulmod(a, b, N)));",
        "address x = ecrecover(bytes32(N - mulmod(a, b, N)), v, r, s);",
        "address x = ecrecover(bytes32(mulmod(a, b, N)), v, r, bytes32(mulmod(b, a, N)));",
        "address x = ecrecover(h, v, r, bytes32( mulmod ( a, b, N ) ));",
        "address x = ecrecover(h, v, r, bytes32(uint256(1) + mulmod(a, b, N)));",
        # The hash or s is a name the function sets with mulmod above the call.
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);",
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(t, v, r, s);",
        "uint256 t = mulmod(a, b, N);\naddress x = ecrecover(h, v, r, bytes32(t));",
        "uint256 t = mulmod(a, b, N);\naddress x = ecrecover(h, v, r, bytes32(uint256(t)));",
        "uint256 t = mulmod(a, b, N);\naddress x = ecrecover(h, v, r, bytes32 ( t ) );",
        "bytes32 t;\nt = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);",
        "bytes32 t = bytes32(N - mulmod(a, b, N));\naddress x = ecrecover(t, v, r, s);",
        "s = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, s);",
        "bytes32 $t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, $t);",
        "bytes32 t =\n  bytes32(\n    mulmod(a, b, N)\n  );\naddress x = ecrecover(h, v, r, t);",
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "t = bytes32(mulmod(b, a, N));\n"
            "address x = ecrecover(h, v, r, t);"
        ),
        "unchecked {\nbytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);\n}",
        "bytes32 t = bytes32(mulmod(a, b, N));\nif (a > b) { x = ecrecover(h, v, r, t); }",
        # A comparison is not a write, with or without brackets before it.
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "require(check(t) == 1);\n"
            "require(t == s || t != r || t >= r || t <= r);\n"
            "address x = ecrecover(h, v, r, t);"
        ),
        # A write below the call says nothing about the value the call was given.
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "address x = ecrecover(h, v, r, t);\n"
            "t = s;\n"
            "t += 1;"
        ),
    ],
)
def test_call_that_does_point_arithmetic(body: str) -> None:
    assert _one(body) == NOT_APPLICABLE


@pytest.mark.parametrize(
    "body",
    [
        # An ordinary signature check.
        "address x = ecrecover(h, v, r, s);",
        "require(ecrecover(h, v, r, s) == owner);",
        "address x = ecrecover(keccak256(abi.encodePacked(h)), v, r, s);",
        "address x = ecrecover(h, v, bytes32(0), s);",
        "address x = ecrecover(h, 0, r, s);",
        "address x = ecrecover(h, v, r, bytes32(0));",
        # s flipped for malleability, without mulmod.
        "s = bytes32(N - uint256(s));\naddress x = ecrecover(h, v, r, s);",
        "address x = ecrecover(h, v, r, bytes32(N - uint256(s)));",
        # mulmod in v or r only.
        "address x = ecrecover(h, uint8(mulmod(a, b, 2)) + 27, r, s);",
        "address x = ecrecover(h, v, bytes32(mulmod(a, b, N)), s);",
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, t, s);",
        # A hash that is not a literal zero.
        "address x = ecrecover(bytes32(1), v, r, s);",
        "address x = ecrecover(bytes32(0x01), v, r, s);",
        "address x = ecrecover(bytes32(0) | h, v, r, s);",
        "address x = ecrecover(bytes32(0x), v, r, s);",
        "address x = ecrecover(ZERO, v, r, s);",
        "bytes32 z = bytes32(0);\naddress x = ecrecover(z, v, r, s);",
        "address x = ecrecover(address(0), v, r, s);",
        "address x = ecrecover(bytes4(0), v, r, s);",
        "address x = ecrecover(bytes32(0)(1), v, r, s);",
        # Other modular arithmetic and other names.
        "address x = ecrecover(h, v, r, bytes32(addmod(a, b, N)));",
        "address x = ecrecover(h, v, r, bytes32(mulmodx(a, b, N)));",
        "address x = ecrecover(h, v, r, bytes32(xmulmod(a, b, N)));",
        "address x = ecrecover(h, v, r, bytes32(lib.mulmod(a, b, N)));",
        "address x = ecrecover(h, v, r, bytes32(mulmod));",
        # A name set with mulmod on one path and from the signature on another.
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "if (a > b) { t = s; }\n"
            "address x = ecrecover(h, v, r, t);"
        ),
        "bytes32 t = s;\nt = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);",
        # A name set with mulmod only below the call.
        "address x = ecrecover(h, v, r, s);\ns = bytes32(mulmod(a, b, N));",
        "bytes32 t;\naddress x = ecrecover(h, v, r, t);\nt = bytes32(mulmod(a, b, N));",
        # A name that is never written, or written in another way.
        "bytes32 t;\naddress x = ecrecover(h, v, r, t);",
        "uint256 t = mulmod(a, b, N);\nt += 1;\naddress x = ecrecover(h, v, r, bytes32(t));",
        (
            "uint256 t = mulmod(a, b, N);\n"
            "t += mulmod(a, b, N);\n"
            "address x = ecrecover(h, v, r, bytes32(t));"
        ),
        # Two writes from the signature, one above the call and one below it.
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "t = s;\n"
            "address x = ecrecover(h, v, r, t);\n"
            "t = s;"
        ),
        "uint256 t = mulmod(a, b, N);\nt <<= 1;\naddress x = ecrecover(h, v, r, bytes32(t));",
        "uint256 t = mulmod(a, b, N);\nt |= 1;\naddress x = ecrecover(h, v, r, bytes32(t));",
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "assembly { t := mload(add(sig, 0x40)) }\n"
            "address x = ecrecover(h, v, r, t);"
        ),
        "bytes32 t;\nassembly { t := mulmod(a, b, N) }\naddress x = ecrecover(h, v, r, t);",
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "(r, t) = split(sig);\n"
            "address x = ecrecover(h, v, r, t);"
        ),
        (
            "bytes32 t = bytes32(mulmod(a, b, N));\n"
            "(bytes32 q, bytes32 t) = split(sig);\n"
            "address x = ecrecover(h, v, r, t);"
        ),
        "(bytes32 q, bytes32 t) = (r, bytes32(mulmod(a, b, N)));\nx = ecrecover(h, v, r, t);",
        # A name of another shape.
        "p.t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, p.t);",
        "t[0] = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t[0]);",
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t ^ s);",
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, pick(t));",
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, bytes31(t));",
        "bytes32 tt = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);",
        "bytes32 t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, tt);",
        "p.t = bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);",
        # The mulmod is not in the expression that sets the name.
        "bytes32 t = s; uint256 u = mulmod(a, b, N);\naddress x = ecrecover(h, v, r, t);",
        "bytes32 t = s\n;\nuint256 u = mulmod(a, b, N);\naddress x = ecrecover(h, v, r, t);",
        "bool same = t == bytes32(mulmod(a, b, N));\naddress x = ecrecover(h, v, r, t);",
        "require(t >= bytes32(mulmod(a, b, N)));\naddress x = ecrecover(h, v, r, t);",
        "require(t <= bytes32(mulmod(a, b, N)));\naddress x = ecrecover(h, v, r, t);",
        "require(t != bytes32(mulmod(a, b, N)));\naddress x = ecrecover(h, v, r, t);",
        # Not four arguments.
        "address x = ecrecover(bytes32(0), v, r);",
        "address x = ecrecover(bytes32(0), v, r, s, s);",
        "address x = ecrecover(bytes32(0));",
        "address x = ecrecover();",
    ],
)
def test_call_that_stays_a_signature_check(body: str) -> None:
    assert _one(body) == KEY_ONLY


def test_a_name_set_with_mulmod_in_another_function_does_not_count() -> None:
    other = (
        "    function g(uint256 a, uint256 b) internal { bytes32 s = bytes32(mulmod(a, b, N)); }"
    )
    body = "address x = ecrecover(h, v, r, s);"
    assert _one(body, before=other) == KEY_ONLY
    assert _one(body, after=other) == KEY_ONLY


def test_a_state_variable_set_with_mulmod_does_not_count() -> None:
    state = "    bytes32 t = bytes32(mulmod(1, 2, 3));"
    assert _one("address x = ecrecover(h, v, r, t);", before=state) == KEY_ONLY


def test_a_name_set_in_the_head_of_the_function_does_not_count() -> None:
    head = (
        "function f(bytes32 h, uint8 v, bytes32 r, bytes32 t) external check(t = mulmod(1, 2, 3))"
    )
    assert _one("address x = ecrecover(h, v, r, t);", head=head) == KEY_ONLY


def test_a_call_written_in_a_comment_or_a_string_changes_nothing() -> None:
    body = (
        "// bytes32 t = bytes32(mulmod(a, b, N));\n"
        "/* t = bytes32(mulmod(a, b, N)); */\n"
        'string memory note = "t = bytes32(mulmod(a, b, N));";\n'
        "address x = ecrecover(h, v, r, t); // ecrecover(bytes32(0), v, r, s)"
    )
    assert _one(body) == KEY_ONLY


def test_a_comment_inside_the_expression_does_not_hide_the_mulmod() -> None:
    body = (
        "bytes32 t = bytes32( // the product\n"
        "    N - mulmod(a, b, N) /* minus */\n"
        ");\n"
        "address x = ecrecover(t /* pseudo hash */, v, r, s);"
    )
    assert _one(body) == NOT_APPLICABLE


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("address x = ecrecover(bytes32(0), v, r, s); address y = ecrecover(0, v, r, s);", True),
        ("address x = ecrecover(bytes32(0), v, r, s); address y = ecrecover(h, v, r, s);", False),
        ("address x = ecrecover(h, v, r, s); address y = ecrecover(0, v, r, s);", False),
        ("address x = ecrecover(0, v, r, s); function(bytes32) q = ecrecover;", False),
        ("address x = lib.ecrecover(bytes32(0), v, r, s);", False),
        ("address x = ecrecover2(bytes32(0), v, r, s);", False),
        ("address x = my_ecrecover(bytes32(0), v, r, s);", False),
        ("address x = ecrecover;", False),
        ("address x = ecrecover (bytes32(0), v, r, s);", True),
        ("address x = ecrecover(bytes32(0), v, r, s", False),
        ("address x = ecrecover(", False),
        ("address x = 1;", False),
        ("", False),
    ],
)
def test_every_ecrecover_on_the_line_must_be_a_call_that_does_point_arithmetic(
    line: str, expected: bool
) -> None:
    assert does_point_arithmetic(line, 0, len(line), None) is expected


def test_only_the_calls_that_open_on_the_line_are_asked() -> None:
    source = "a = ecrecover(0, v, r, s);\nb = ecrecover(h, v, r, s);\nc = ecrecover(0, v, r, s);\n"
    first = source.index("\n")
    second = source.index("\n", first + 1)
    assert does_point_arithmetic(source, 0, first, None) is True
    assert does_point_arithmetic(source, first + 1, second, None) is False
    assert does_point_arithmetic(source, second + 1, len(source), None) is True
    assert does_point_arithmetic(source, 0, len(source), None) is False


def test_two_calls_in_one_function_are_each_decided_on_their_own() -> None:
    body = (
        "bytes32 t = bytes32(mulmod(a, b, N));\n"
        "address x = ecrecover(h, v, r, t);\n"
        "require(ecrecover(h, v, r, s) == owner);"
    )
    assert _support(_function(body)) == [NOT_APPLICABLE, KEY_ONLY]


def test_a_call_outside_any_function_is_decided_from_its_arguments_alone() -> None:
    zero = "contract C {\n    address x = ecrecover(bytes32(0), 27, bytes32(0), bytes32(0));\n}\n"
    inline = "contract C {\n    address x = ecrecover(H, 27, R, bytes32(mulmod(1, 2, 3)));\n}\n"
    named = (
        "contract C {\n"
        "    bytes32 t = bytes32(mulmod(1, 2, 3));\n"
        "    address x = ecrecover(H, 27, R, t);\n"
        "}\n"
    )
    assert _support(zero) == [NOT_APPLICABLE]
    assert _support(inline) == [NOT_APPLICABLE]
    assert _support(named) == [NOT_ASSESSED]


def test_other_labels_on_the_same_line_keep_their_answers() -> None:
    body = (
        "bytes32 t = bytes32(mulmod(a, b, N));\n"
        "address x = ecrecover(h, v, r, t); bytes4 m = IERC1271(o).isValidSignature(h, sig);"
    )
    findings = scan_solidity_source(_function(body))
    assert [(item["matched_pattern"], item["signer_support"]) for item in findings] == [
        ("ecrecover", NOT_APPLICABLE),
        ("isValidSignature", CONTRACT_ONLY),
    ]


def test_point_arithmetic_is_not_a_key_recovery_for_the_checks_around_it() -> None:
    """A contract check beside it is passed by a contract only, not by a key or a contract."""
    ask = "require(IERC1271(o).isValidSignature(h, sig) == MAGIC);"
    arithmetic = "address x = ecrecover(bytes32(0), v, r, s);"
    recovery = "address x = ecrecover(h, v, r, s);"
    assert _support(_function(f"{arithmetic}\n{ask}")) == [NOT_APPLICABLE, CONTRACT_ONLY]
    assert _support(_function(f"{recovery}\n{ask}")) == [KEY_OR_CONTRACT, KEY_OR_CONTRACT]


def test_point_arithmetic_keeps_its_answer_where_no_entry_point_reaches_it() -> None:
    """The answer does not depend on who calls the function."""
    source = (
        "library L {\n"
        "    function mul(uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {\n"
        "        return ecrecover(bytes32(0), v, r, s);\n"
        "    }\n"
        "}\n"
    )
    assert _support(source) == [NOT_APPLICABLE]
    scan = scan_deployed_source_set({"L.sol": source, "C.sol": "contract C {}\n"}, "C")
    assert [item["signer_support"] for item in scan.findings] == [NOT_APPLICABLE]


def test_answer_is_the_same_each_time_and_changes_no_finding() -> None:
    first = scan_solidity_source(_VRF)
    assert scan_solidity_source(_VRF) == first
    plain = _VRF.replace("mulmod", "addmod").replace("ecrecover(bytes32(0)", "ecrecover(bytes32(1)")
    kept = ("line_number", "matched_pattern", "file_path")
    assert [[item[key] for key in kept] for item in scan_solidity_source(plain)] == [
        [item[key] for key in kept] for item in first
    ]


# --- The kind and its note ------------------------------------------------------------------------


def test_the_kind_is_not_the_kind_of_any_label() -> None:
    """It is decided from the call, so ``ecrecover`` keeps the kind of a key recovery."""
    assert signer_support.POINT not in signer_support.LABEL_KINDS.values()
    assert signer_support.LABEL_KINDS["ecrecover"] == signer_support.KEY
    assert signer_support.line_kind("ecrecover", "ecrecover(bytes32(0), v, r, s)") == "KEY"
    assert signer_support._DIRECT[signer_support.POINT] == (NOT_APPLICABLE, POINT_NOTE)


def test_only_the_ecrecover_label_is_looked_at() -> None:
    """A library call on a line that would pass as point arithmetic keeps its answer."""
    source = prepare_source_for_scan(
        _function("address x = ECDSA.recover(bytes32(0), v, r, bytes32(mulmod(a, b, N)));")
    )
    line = next(i for i, text in enumerate(source.split("\n")) if "ECDSA" in text)
    answers = assess_signer_support(source, [(line, "ECDSA.")])
    assert [answer.support for answer in answers] == [KEY_ONLY]


def test_a_finding_past_the_last_line_is_not_point_arithmetic() -> None:
    source = prepare_source_for_scan(_function("address x = ecrecover(bytes32(0), v, r, s);"))
    answers = assess_signer_support(source, [(10_000, "ecrecover")])
    assert [answer.support for answer in answers] == [NOT_ASSESSED]


def test_the_module_imports_the_standard_library_and_the_scanner_only() -> None:
    text = (REPO_ROOT / "src" / "scanner" / "point_arithmetic.py").read_text(encoding="utf-8")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(str(node.module))
    assert imported == {"__future__", "re", "dataclasses", "scanner.brackets", "scanner.limits"}


# --- The writes of a function ---------------------------------------------------------------------


def _writes(body: str) -> FunctionWrites:
    return FunctionWrites(body, 0, len(body))


def test_writes_are_asked_about_by_name_and_by_where_the_call_is() -> None:
    body = "t = mulmod(a, b, N); u = s; t = s;"
    writes = _writes(body)
    second = body.rindex("t = s")
    assert writes.set_with_mulmod_before("t", 0) is False
    assert writes.set_with_mulmod_before("t", 1) is True
    assert writes.set_with_mulmod_before("t", second) is True
    assert writes.set_with_mulmod_before("t", second + 1) is False
    assert writes.set_with_mulmod_before("u", len(body)) is False
    assert writes.set_with_mulmod_before("s", len(body)) is False
    assert writes.set_with_mulmod_before("missing", len(body)) is False
    assert writes.set_with_mulmod_before("", len(body)) is False


def test_writes_outside_the_body_are_not_read() -> None:
    source = "t = mulmod(a, b, N); { u = mulmod(a, b, N); } w = mulmod(a, b, N);"
    start, end = source.index("{"), source.index("}")
    writes = FunctionWrites(source, start, end)
    assert writes.set_with_mulmod_before("u", len(source)) is True
    assert writes.set_with_mulmod_before("t", len(source)) is False
    assert writes.set_with_mulmod_before("w", len(source)) is False


def test_expression_that_ends_outside_the_body_is_not_read() -> None:
    source = "{ t = mulmod(a, b, N) } ;"
    assert FunctionWrites(source, 0, source.index("}")).set_with_mulmod_before("t", 99) is False
    assert FunctionWrites(source, 0, len(source)).set_with_mulmod_before("t", 99) is True


@pytest.mark.parametrize(("extra", "read"), [(-1, True), (0, True), (1, False), (1_000, False)])
def test_expression_length_limit(extra: int, read: bool) -> None:
    """The ``;`` must come within ``MAX_EXPRESSION_CHARS`` of the ``=``."""
    expression = " mulmod(a, b, N)".ljust(MAX_EXPRESSION_CHARS + extra - 1)
    body = f"t ={expression};\naddress x = ecrecover(h, v, r, t);"
    assert body.index(";") - body.index("=") == MAX_EXPRESSION_CHARS + extra
    assert (_one(body) == NOT_APPLICABLE) is read


@pytest.mark.parametrize(("extra", "read"), [(-1, True), (0, True), (1, False), (1_000, False)])
def test_argument_length_limit(extra: int, read: bool) -> None:
    padding = " " * (MAX_EXPRESSION_CHARS + extra - len("bytes32(0)"))
    zero = f"bytes32({padding}0)"
    assert len(zero) == MAX_EXPRESSION_CHARS + extra
    assert (_one(f"address x = ecrecover({zero}, v, r, s);") == NOT_APPLICABLE) is read
    product = f"bytes32({padding[:-14]}mulmod(a, b, N))"
    assert len(product) == MAX_EXPRESSION_CHARS + extra
    assert (_one(f"address x = ecrecover(h, v, r, {product});") == NOT_APPLICABLE) is read


def test_argument_length_does_not_count_the_space_around_it() -> None:
    wide = " " * 1_000
    assert _one(f"address x = ecrecover({wide}bytes32(0){wide}, v, r, s);") == NOT_APPLICABLE


def test_one_argument_too_long_to_read_does_not_hide_the_other() -> None:
    long_hash = "h" + " | h" * MAX_EXPRESSION_CHARS
    assert _one(f"address x = ecrecover({long_hash}, v, r, bytes32(mulmod(a, b, N)));") == (
        NOT_APPLICABLE
    )
    assert _one(f"address x = ecrecover({long_hash}, v, r, s);") == KEY_ONLY


@pytest.mark.parametrize(("extra", "read"), [(-1, True), (0, True), (1, False), (1_000, False)])
def test_tuple_length_limit(extra: int, read: bool) -> None:
    """A tuple too long to read may write any name, so no name counts below it."""
    inside = "q,".ljust(MAX_EXPRESSION_CHARS + extra - 2) + "w"
    body = (
        "bytes32 t = bytes32(mulmod(a, b, N));\n"
        f"({inside}) = split(sig);\n"
        "address x = ecrecover(h, v, r, t);"
    )
    assert body.index(") =") - body.index("(q,") == MAX_EXPRESSION_CHARS + extra
    assert (_one(body) == NOT_APPLICABLE) is read


def test_tuple_too_long_to_read_says_nothing_about_a_call_above_it() -> None:
    inside = "q,".ljust(MAX_EXPRESSION_CHARS * 2) + "w"
    body = (
        "bytes32 t = bytes32(mulmod(a, b, N));\n"
        "address x = ecrecover(h, v, r, t);\n"
        f"({inside}) = split(sig);\n"
        "address y = ecrecover(h, v, r, t);"
    )
    assert _support(_function(body)) == [NOT_APPLICABLE, KEY_ONLY]


def test_tuple_that_opens_before_the_body_is_not_read() -> None:
    source = "(t, u) = g(); t = mulmod(a, b, N); x = ecrecover(h, v, r, t);"
    call = source.index("x =")
    assert FunctionWrites(source, 0, len(source)).set_with_mulmod_before("t", call) is False
    assert FunctionWrites(source, 1, len(source)).set_with_mulmod_before("t", call) is True


def test_another_key_recovery_on_the_line_keeps_its_answer() -> None:
    """Only the ``ecrecover`` finding of a line is changed, not a library call beside it."""
    body = "address x = ecrecover(bytes32(0), v, r, s); address y = ECDSA.recover(h, sig);"
    findings = scan_solidity_source(_function(body))
    assert [(item["matched_pattern"], item["signer_support"]) for item in findings] == [
        ("ecrecover", NOT_APPLICABLE),
        ("ECDSA.", KEY_ONLY),
    ]


@pytest.mark.parametrize(
    "body",
    [
        "address x = ecrecover(h, v, r, s);",
        "address x = ecrecover(bytes32(0), v, r, s);",
        "address x = ecrecover(bytes32(0), v, r, s);\nrequire(ecrecover(h, v, r, s) == o);",
        "address y = ECDSA.recover(h, sig);",
        "bytes4 m = IERC1271(o).isValidSignature(h, sig);",
    ],
)
def test_functions_of_a_source_are_read_once(body: str, monkeypatch: pytest.MonkeyPatch) -> None:
    read: list[int] = []
    real = signer_support._units

    def counted(sources: Mapping[str, str]) -> dict[str, signer_support._Unit]:
        read.append(len(sources))
        return real(sources)

    monkeypatch.setattr(signer_support, "_units", counted)
    scan_solidity_source(_function(body))
    assert read == [1]


def test_function_without_the_word_is_not_read_for_its_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A source that never says ``mulmod`` cannot set a name with it."""
    built: list[int] = []
    real = signer_support.FunctionWrites

    def counted(source: str, start: int, end: int) -> FunctionWrites:
        built.append(start)
        return real(source, start, end)

    monkeypatch.setattr(signer_support, "FunctionWrites", counted)
    scan_solidity_source(_function("address x = ecrecover(h, v, r, s);"))
    assert built == []
    scan_solidity_source(
        _function("uint256 t = mulmod(a, b, N);\naddress x = ecrecover(h, v, r, s);")
    )
    assert len(built) == 1


def test_writes_of_a_function_are_read_once_for_all_its_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[int] = []
    real = signer_support.FunctionWrites

    def counted(source: str, start: int, end: int) -> FunctionWrites:
        built.append(start)
        return real(source, start, end)

    monkeypatch.setattr(signer_support, "FunctionWrites", counted)
    calls = "address x = ecrecover(h, v, r, t);\n" * 50
    other = "    function g(bytes32 h) external { require(ecrecover(h, 27, h, h) == o); }"
    source = _function(f"bytes32 t = bytes32(mulmod(a, b, N));\n{calls}", after=other)
    assert _support(source) == [NOT_APPLICABLE] * 50 + [KEY_ONLY]
    assert len(built) == 2
    assert len(set(built)) == 2


# --- Text written to be slow ----------------------------------------------------------------------

_OPEN = "contract C { function f() external {\n"
_SET = "bytes32 t = bytes32(mulmod(a, b, N));\n"
_CALL = "x = ecrecover(h, v, r, t);\n"


def _numbered(template: str, size: int) -> str:
    count = size // (len(template) + 2)
    return "".join(template.format(i=index) for index in range(count))


HOSTILE_SHAPES: dict[str, tuple[str, str | None]] = {
    "many-calls-in-one-function": (
        _OPEN + _SET + _CALL * (HOSTILE_CHARS // len(_CALL)) + "}}",
        NOT_APPLICABLE,
    ),
    "many-names-each-set-and-used": (
        _OPEN
        + _numbered(
            "bytes32 t{i} = bytes32(mulmod(a, b, N)); x = ecrecover(h, v, r, t{i});\n",
            HOSTILE_CHARS,
        )
        + "}}",
        NOT_APPLICABLE,
    ),
    "many-writes-of-one-name-then-many-calls": (
        _OPEN
        + "t = bytes32(mulmod(a, b, N));\n" * (HOSTILE_CHARS // 60)
        + _CALL * (HOSTILE_CHARS // 54)
        + "}}",
        NOT_APPLICABLE,
    ),
    "many-functions-each-with-a-call": (
        "contract C {\n"
        + _numbered(
            "function f{i}() external {{ " + _SET.strip() + " " + _CALL.strip() + " }}\n",
            HOSTILE_CHARS,
        )
        + "}",
        NOT_APPLICABLE,
    ),
    "many-tuples-holding-the-name": (
        _OPEN + _SET + "(q, t) = g();\n" * (HOSTILE_CHARS // 14) + _CALL + "}}",
        KEY_ONLY,
    ),
    "many-long-tuples": (
        _OPEN + _SET + ("(" + "q, " * 200 + "w) = g();\n") * (HOSTILE_CHARS // 610) + _CALL + "}}",
        KEY_ONLY,
    ),
    "nested-brackets-before-an-equals-sign": (
        _OPEN
        + _SET
        + "(" * (HOSTILE_CHARS // 2)
        + ")" * (HOSTILE_CHARS // 2)
        + " = 1;\n"
        + _CALL
        + "}}",
        KEY_ONLY,
    ),
    "closing-brackets-each-before-an-equals-sign": (
        _OPEN
        + _SET
        + "(" * (HOSTILE_CHARS // 4)
        + ") =" * (HOSTILE_CHARS // 4)
        + ";\n"
        + _CALL
        + "}}",
        KEY_ONLY,
    ),
    "unclosed-calls": ("x = ecrecover(bytes32(0), " * (HOSTILE_CHARS // 26), None),
    "calls-with-very-many-arguments": (
        _OPEN + "x = ecrecover(" + "bytes32(0), " * (HOSTILE_CHARS // 12) + "s);\n}}",
        KEY_ONLY,
    ),
    "one-long-name-written-once": (
        _OPEN + "t" * HOSTILE_CHARS + " = bytes32(mulmod(a, b, N));\n" + _CALL + "}}",
        KEY_ONLY,
    ),
    "one-long-run-of-spaces-after-each-name": (
        _OPEN + _SET + ("q" + " " * 99) * (HOSTILE_CHARS // 100) + ";\n" + _CALL + "}}",
        NOT_APPLICABLE,
    ),
    "casts-nested-deeply-around-a-zero": (
        _OPEN
        + ("x = ecrecover(" + "bytes32(" * 28 + "0" + ")" * 28 + ", v, r, s);\n")
        * (HOSTILE_CHARS // 270)
        + "}}",
        NOT_APPLICABLE,
    ),
    "one-statement-without-an-end": (
        _OPEN + "t = " + "mulmod(a, b, N) + " * (HOSTILE_CHARS // 18) + "1\n" + _CALL + "}}",
        KEY_ONLY,
    ),
}


@pytest.mark.parametrize("shape", sorted(HOSTILE_SHAPES))
def test_hostile_shape_is_scanned_within_the_time_budget(shape: str) -> None:
    source, expected = HOSTILE_SHAPES[shape]
    assert len(source) >= HOSTILE_CHARS * 0.9

    started = time.perf_counter()
    findings = scan_solidity_source(source)
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_BUDGET_SECONDS, f"{shape}: {elapsed:.2f}s for {len(source)} characters"
    assert findings
    if expected is not None:
        assert {item["signer_support"] for item in findings} == {expected}
