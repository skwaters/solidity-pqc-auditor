"""Stand-in answers of the reason step, for tests that script a model.

The step refuses a reason that does not name what is on the matched line, so a stand-in
cannot give one fixed reason to every finding. It reads the name out of the prompt, and
the kind of cryptography where the prompt asks for one.
"""

from __future__ import annotations

import json
import re

_WRITTEN = re.compile(r"Name what is called or defined on it, written `([^`]+)`\.")
_KIND = re.compile(r"Say what kind of cryptography that is, written `([^`]+)`\.")


def reason_for(prompt: str) -> str:
    """Return a reason that passes the step's checks for the finding a prompt is about."""
    found = _WRITTEN.search(prompt)
    if found is None:
        raise AssertionError("not a prompt of the reason step")
    kind = _KIND.search(prompt)
    of_kind = f" ({kind.group(1)})" if kind else ""
    return f"The line uses {found.group(1)}{of_kind}, and a stand-in says no more about it."


def reason_json(prompt: str) -> str:
    """Return the step's one-key answer to a prompt."""
    return json.dumps({"rationale": reason_for(prompt)})
