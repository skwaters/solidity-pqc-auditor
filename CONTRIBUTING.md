# Contributing

Thank you for contributing to `solidity-pqc-auditor`.

## Workflow (dev → staging → prod)

1. **Dev:** Create a feature branch from `main`. Open or link a GitHub issue first.
2. **Staging:** Open a pull request into `main`. CI (`.github/workflows/ci.yml`) is the staging gate and must pass.
3. **Prod:** Merged `main` is releasable. Cut a version tag (`vX.Y.Z`) for intentional releases. Golden-dataset evals (`.github/workflows/evals.yml`) track production-quality metrics once `evals/run_eval.py` lands.

Never push directly to `main`. Every PR description must include `Closes #<issue>`.

`main` is protected. Merges require a pull request and these CI checks:

- `Lint, typecheck, test (3.11)`
- `Lint, typecheck, test (3.12)`
- `Secrets scan`

The protected branch must be up to date with `main` before merge. Direct pushes, force pushes, and branch deletion are disallowed.

Each pull request closes exactly one issue and contains only that issue's changes. If an issue depends on another issue that is not yet on `main`, branch from that predecessor, open the pull request against the predecessor branch, and retarget it to `main` after the predecessor merges.

## Local checks (run before you push)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src evals
pytest -q
```

## Architecture rules

- Deterministic static analysis lives in `src/scanner/` (no LLM SDK imports).
- Shared contracts live in `src/schemas/` (no LLM SDK imports).
- LLM integration lives only in `src/llm/`.
- Follow `AGENTS.md` for agent/process standards and testing expectations.

## Issue templates

Use the Feature Request or Bug Report templates under `.github/ISSUE_TEMPLATE/`. Every issue needs **Context**, **Technical Requirements**, and **Acceptance Criteria** (including `pytest`).
