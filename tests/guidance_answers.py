"""Stand-in answers of the guidance step, for tests that script a model.

The step refuses a reason that does not name what the scanner matched, so a stand-in
cannot give one fixed reason to every finding. It reads the name out of the prompt.
"""

from __future__ import annotations

import json
import re

_WRITTEN = re.compile(r"Name what the scanner matched on it, written `([^`]+)`\.")


def reason_for(prompt: str) -> str:
    """Return a reason that passes the step's checks for the finding a prompt is about."""
    found = _WRITTEN.search(prompt)
    if found is None:
        raise AssertionError("not a prompt of the guidance step")
    return f"The matched line uses {found.group(1)}, and a stand-in says no more of it."


def guidance_json(prompt: str, guidance: str) -> str:
    """Return the step's two-key answer to a prompt, with the guidance given."""
    return json.dumps({"rationale": reason_for(prompt), "migration_guidance": guidance})
