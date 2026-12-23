"""Stand-in answers of the reason step, for tests that script a model.

The step refuses a reason that does not name what is on the matched line, so a stand-in
cannot give one fixed reason to every finding. It reads the name out of the prompt.
"""

from __future__ import annotations

import json
import re

from llm.reason import REASON_PROMPT_OPENING

_WRITTEN = re.compile(r"Name what is called or defined on it, written `([^`]+)`\.")


def is_reason_prompt(prompt: str) -> bool:
    """Return whether a prompt is one of the reason step's."""
    return prompt.startswith(REASON_PROMPT_OPENING)


def reason_for(prompt: str) -> str:
    """Return a reason that passes the step's checks for the finding a prompt is about."""
    found = _WRITTEN.search(prompt)
    if found is None:
        raise AssertionError("not a prompt of the reason step")
    return f"The line uses {found.group(1)}, and a stand-in says no more about it."


def reason_json(prompt: str) -> str:
    """Return the step's one-key answer to a prompt."""
    return json.dumps({"rationale": reason_for(prompt)})
