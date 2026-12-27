"""What a text says about the function a matched line is in, read without a model.

A model that writes about a finding is shown a window of the source, and names the
function the line is in when it can. Two ways it gets that wrong are found here from the
window alone:

* it speaks of a function whose header comes after the line, which the line is not in;
* it calls something a function, in quotes, that is not a function's name. This happens
  when the window starts in the middle of a declaration and the model quotes what is
  left of it.

The reason step (``llm.reason``) and the guidance step (``llm.guidance``) both refuse a
text for these. A wrong function named in words these patterns do not foresee is not
found.
"""

from __future__ import annotations

import re

from schemas.audit_schema import CryptographicFinding

_NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
_FUNCTION_HEADER = re.compile(rf"\bfunction\s+({_NAME})\s*\(")
_IDENTIFIER = re.compile(_NAME)
_QUOTE = r"[`'\"]?"
_QUOTED = r"[`'\"]([^`'\"\n]{0,200})[`'\"]"
_CALLED_A_FUNCTION = re.compile(
    rf"\bfunction\s+{_QUOTED}|{_QUOTED}\s+function\b", flags=re.IGNORECASE
)
_A_FUNCTION_NAME = re.compile(rf"{_NAME}(?:\.{_NAME})*(?:\(\))?")

BELOW_THE_LINE = "it names a function that starts below the line, which the line is not in: "
NOT_A_NAME = (
    "it calls something a function that is not a function's name. Name the function only "
    "when the source shows its name"
)


def speaks_of_function(text: str, name: str) -> bool:
    """Return whether a text speaks of ``name`` as a function.

    The wordings read are "in ``name``" (also "inside" and "within", with or without
    "the" and "function"), "function ``name``", "``name`` function" and "``name``()".
    The name may stand in quotes. A name used as a plain word, as in "to recover the
    signer", is not one of them.
    """
    named = rf"{_QUOTE}{re.escape(name)}(?![\w$]){_QUOTE}"
    forms = (
        rf"\b(?:in|inside|within)\s+(?:the\s+)?(?:function\s+)?{named}"
        rf"|\bfunction\s+{named}"
        rf"|(?<![\w$.]){named}(?:\(\))?\s+function\b"
        rf"|(?<![\w$.]){re.escape(name)}\(\)"
    )
    return re.search(forms, text, flags=re.IGNORECASE) is not None


def functions_below_the_line(finding: CryptographicFinding) -> list[str]:
    """Return the functions whose header comes after the matched line in the quoted source.

    The line cannot be inside one of them. A name that the matched line itself uses is
    left out, since the line may call that function, and so is a name with a header at
    or above the line. Where the line's text occurs more than once in the quoted
    source, only the functions below its last occurrence are returned, so none is
    returned wrongly.
    """
    lines = finding.context_window.splitlines()
    at = [index for index, line in enumerate(lines) if line == finding.sink_line]
    if not at:
        return []
    above = set(_FUNCTION_HEADER.findall("\n".join(lines[: at[-1]])))
    used = set(_IDENTIFIER.findall(finding.sink_line))
    below = _FUNCTION_HEADER.findall("\n".join(lines[at[-1] + 1 :]))
    return sorted(set(below) - above - used)


def functions_named_below(text: str, finding: CryptographicFinding) -> list[str]:
    """Return the functions below the line that a text speaks of as functions."""
    return [name for name in functions_below_the_line(finding) if speaks_of_function(text, name)]


def calls_a_function_what_is_not_a_name(text: str) -> bool:
    """Return whether a text says "function" of something in quotes that is not a name.

    A name is an identifier, which may be qualified (``P256.verify``) and may end in
    ``()``. Anything else in the quotes, such as a piece of a declaration, is not one.
    Only what stands in quotes is read: "the function shown" names nothing.
    """
    for before, after in _CALLED_A_FUNCTION.findall(text):
        if not _A_FUNCTION_NAME.fullmatch((before or after).strip()):
            return True
    return False


def misplaced_function(text: str, finding: CryptographicFinding) -> list[str]:
    """Return what a text gets wrong about the function the matched line is in."""
    problems = []
    below = functions_named_below(text, finding)
    if below:
        problems.append(BELOW_THE_LINE + ", ".join(below))
    if calls_a_function_what_is_not_a_name(text):
        problems.append(NOT_A_NAME)
    return problems
