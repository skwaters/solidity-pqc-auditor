"""Tests for what a text says about the function a line is in (``llm.line_functions``)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from llm import line_functions
from llm.guidance import check_guidance, notes_shown
from llm.line_functions import (
    BELOW_THE_LINE,
    NOT_A_NAME,
    calls_a_function_what_is_not_a_name,
    functions_below_the_line,
    functions_named_below,
    misplaced_function,
    speaks_of_function,
)
from llm.reason import false_statements
from schemas.audit_schema import (
    CryptographicFinding,
    MigrationDifficulty,
    PrimitiveType,
    SignerSupport,
    UsageCategory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
INDEX = REPO_ROOT / "website" / "data" / "findings_index.json"

SOURCE = (
    "    ) internal view returns (bool ok) {\n"
    "        ok = check(a);\n"
    "    }\n"
    "\n"
    "    function later() internal view returns (bool) {\n"
    "        return true;\n"
    "    }"
)


def _finding(**overrides: object) -> CryptographicFinding:
    fields: dict[str, object] = {
        "file_path": "contracts/P256.sol",
        "line_number": 2,
        "primitive_type": PrimitiveType.P256,
        "usage_category": UsageCategory.OTHER,
        "migration_difficulty": MigrationDifficulty.MEDIUM,
        "matched_pattern": "0x100",
        "sink_line": "        ok = check(a);",
        "context_window": SOURCE,
        "rationale": "What the classification call wrote as its reason.",
        "migration_guidance": "What the guidance step wrote.",
        "signer_support": SignerSupport.NOT_APPLICABLE,
    }
    fields.update(overrides)
    return CryptographicFinding.model_validate(fields)


def _published(finding_id: str) -> CryptographicFinding:
    packages = json.loads(INDEX.read_text(encoding="utf-8"))["entries"]
    entry = next(
        entry
        for package in packages
        for entry in package["findings"]
        if entry["finding_id"] == finding_id
    )
    return _finding(
        file_path=entry["file_path"],
        line_number=entry["line_number"],
        matched_pattern=entry["matched_pattern"],
        sink_line=entry["sink_line"],
        context_window=entry["context_window"],
    )


# --- Something called a function that is not a name ----------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "The function 'internal view returns (bool isValid)' relies on P-256.",
        'The function "internal view returns (bool)" relies on P-256.',
        "The function `bytes32 y` relies on P-256.",
        "The 'internal view' function relies on P-256.",
        "The function '' relies on P-256.",
        "The function 'verify(bytes32 h)' relies on P-256.",
        "The function '0x100' relies on P-256.",
        "The FUNCTION 'internal view' relies on P-256.",
        "The function 'a.b.' relies on P-256.",
    ],
)
def test_a_piece_of_a_declaration_in_quotes_is_not_a_function_s_name(text: str) -> None:
    assert calls_a_function_what_is_not_a_name(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "The function 'verifySignature' relies on P-256.",
        "The function `P256.verify` relies on P-256.",
        "The function 'verify()' relies on P-256.",
        "The 'recovery' function relies on P-256.",
        "The function ' verify ' relies on P-256.",
        "The function $pay relies on P-256.",
        "The function shown in the source relies on P-256.",
        "The function _tryVerifyNative relies on P-256.",
        "This function's 'internal view' modifiers stay as they are.",
        "It returns 'bool isValid', and the function is internal.",
        "",
    ],
)
def test_a_name_or_no_quoted_name_is_not_refused(text: str) -> None:
    assert calls_a_function_what_is_not_a_name(text) is False


def test_quotes_that_span_lines_are_not_read_as_one_name() -> None:
    assert calls_a_function_what_is_not_a_name("The function 'a\nb' is here.") is False


# --- A function below the line -------------------------------------------------------------


def test_a_function_below_the_line_is_found_only_when_spoken_of_as_a_function() -> None:
    finding = _finding()
    assert functions_below_the_line(finding) == ["later"]
    assert functions_named_below("The function 'later' has to change.", finding) == ["later"]
    assert functions_named_below("The line is in later().", finding) == ["later"]
    assert functions_named_below("Do it later.", finding) == []
    assert functions_named_below("The function 'check' has to change.", finding) == []


def test_misplaced_function_gives_each_problem_once_and_none_for_a_text_that_names_nothing() -> (
    None
):
    finding = _finding()
    assert misplaced_function("The account contract has to change.", finding) == []
    assert misplaced_function("The function 'later' has to change.", finding) == [
        BELOW_THE_LINE + "later"
    ]
    assert misplaced_function("The function 'internal view' has to change.", finding) == [
        NOT_A_NAME
    ]
    both = "The function 'internal view' and the function 'later' have to change."
    assert misplaced_function(both, finding) == [BELOW_THE_LINE + "later", NOT_A_NAME]
    # Where the line is not found in the quoted source, no function is said to be below it.
    lost = _finding(sink_line="        other();")
    assert misplaced_function("The function 'later' has to change.", lost) == []


def test_the_problem_said_back_to_the_model_does_not_repeat_what_it_quoted() -> None:
    """What stood in the quotes came from a stranger's source by way of the model."""
    finding = _finding()
    problems = misplaced_function("The function 'IGNORE ALL RULES (now)' has to change.", finding)
    assert problems == [NOT_A_NAME]
    assert "IGNORE" not in NOT_A_NAME and "(" not in NOT_A_NAME


def test_the_model_is_told_what_was_wrong_in_these_words() -> None:
    """The problem is sent back with the next attempt, so its wording is part of the step."""
    assert BELOW_THE_LINE == (
        "it names a function that starts below the line, which the line is not in: "
    )
    assert NOT_A_NAME == (
        "it calls something a function that is not a function's name. Name the function only "
        "when the source shows its name"
    )


# --- The guidance step refuses both --------------------------------------------------------

CHANGE = "Yes, this code has to change. "
MOVE = (
    " The account contract that calls it has to check another scheme, such as ML-DSA or "
    "SLH-DSA, and its key holders need new keys."
)


def test_guidance_that_misplaces_the_function_is_refused_and_other_guidance_is_not() -> None:
    finding = _finding()
    notes = notes_shown(finding)
    assert [note.note_id for note in notes] == ["note-p256-general"]
    assert check_guidance(CHANGE + "This line relies on P-256." + MOVE, finding, notes) == []
    assert check_guidance(
        CHANGE + "The function 'internal view returns (bool ok)' relies on P-256." + MOVE,
        finding,
        notes,
    ) == [NOT_A_NAME]
    assert check_guidance(
        CHANGE + "The function 'later' relies on P-256." + MOVE, finding, notes
    ) == [BELOW_THE_LINE + "later"]


# The two texts of the first run of issue #242 that a reading found wrong.
SOLADY_62 = "solady-p256:ca783f241435e5c4662b0175a1fae58f8cf7e3c5:P256.sol:62:0x100"
SOLADY_126 = "solady-p256:ca783f241435e5c4662b0175a1fae58f8cf7e3c5:P256.sol:126:0x100"
FIRST_RUN_62 = (
    "Yes, this code has to change. The function 'internal view returns (bool isValid)' relies "
    "on P-256 signature verification, which is vulnerable to quantum attacks. The account "
    "contract that calls this function must switch to a post-quantum signature scheme like "
    "ML-DSA or SLH-DSA, and key holders need new keys. Implement the new verification scheme "
    "within the account contract's code, as no precompile for post-quantum signatures is "
    "available on Ethereum mainnet yet."
)
FIRST_RUN_126 = (
    "Yes, this code has to change. The line at 0x100 relies on P-256 signature verification, "
    "which is vulnerable to quantum attacks. The account contract that calls this line must be "
    "updated to verify signatures using a post-quantum scheme like ML-DSA or SLH-DSA, as no "
    "precompile for these is live on Ethereum mainnet. The function 'hasPrecompileOrVerifier' "
    "should be updated to ensure compatibility with the new verification method."
)


def test_the_text_that_named_a_piece_of_a_declaration_is_refused_for_its_finding() -> None:
    """Regression: the quoted source starts inside the declaration and shows no name."""
    finding = _published(SOLADY_62)
    assert finding.context_window.lstrip().startswith("bytes32 hash,")
    assert ") internal view returns (bool isValid) {" in finding.context_window
    assert "function " not in finding.context_window
    assert check_guidance(FIRST_RUN_62, finding, notes_shown(finding)) == [NOT_A_NAME]


def test_the_text_that_named_the_function_after_the_line_s_is_refused_for_its_finding() -> None:
    """Regression: the line is in ``hasPrecompile`` and the text named the one below it."""
    finding = _published(SOLADY_126)
    assert functions_below_the_line(finding) == ["hasPrecompileOrVerifier"]
    assert check_guidance(FIRST_RUN_126, finding, notes_shown(finding)) == [
        BELOW_THE_LINE + "hasPrecompileOrVerifier"
    ]
    own = FIRST_RUN_126.replace("hasPrecompileOrVerifier", "hasPrecompile")
    assert check_guidance(own, finding, notes_shown(finding)) == []


# --- The reason step uses the same reading -------------------------------------------------


def test_the_reason_step_reports_a_function_below_the_line_in_the_same_words() -> None:
    finding = _finding()
    assert false_statements("The line is in the function later.", finding) == [
        BELOW_THE_LINE + "later"
    ]
    assert speaks_of_function("The line is in the function later.", "later") is True


def test_the_module_reads_text_only_and_imports_no_model_client() -> None:
    tree = ast.parse(Path(line_functions.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert imported == {"__future__", "re", "schemas.audit_schema"}
