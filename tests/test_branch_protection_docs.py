"""Documented main-branch protection names the required CI checks."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
REQUIRED_CHECKS = (
    "Lint, typecheck, test (3.11)",
    "Lint, typecheck, test (3.12)",
    "Secrets scan",
)


def test_contributing_names_required_main_checks() -> None:
    text = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "protected" in text
    assert "pull request" in text
    for check in REQUIRED_CHECKS:
        assert check in text


def test_branch_protection_payload_requires_ci_checks() -> None:
    payload = json.loads(
        (REPO_ROOT / ".github" / "branch-protection-main.json").read_text(encoding="utf-8")
    )
    checks = payload["required_status_checks"]
    assert checks["strict"] is True
    assert checks["contexts"] == list(REQUIRED_CHECKS)
    assert payload["enforce_admins"] is True
    assert payload["required_pull_request_reviews"]["required_approving_review_count"] == 0
    assert payload["allow_force_pushes"] is False
    assert payload["allow_deletions"] is False
    assert payload["restrictions"] is None


def test_ci_workflow_job_names_match_required_checks() -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "name: Lint, typecheck, test (${{ matrix.python-version }})" in workflow
    assert 'python-version: ["3.11", "3.12"]' in workflow
    assert "name: Secrets scan" in workflow
