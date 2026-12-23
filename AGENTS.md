# Solidity Cryptographic Dependency Auditor — Agent Operating Rules

These rules apply to all work on this project across sessions.

## 1. Architecture Split

Keep **deterministic static analysis** completely separate from **non-deterministic LLM calls**.

- The scanner module (`src/scanner/`) must remain fully deterministic.
- Never mix LLM SDK imports into the scanner module.
- LLM integration lives only under `src/llm/`.
- Shared data contracts live under `src/schemas/`.

## 2. Ticket-Driven Execution

Only implement the exact ticket assigned. Each assigned issue is delivered in its own pull request.

- Do not scaffold unrequested UIs, databases, or extra features.
- Do not expand scope beyond the current ticket's acceptance criteria.
- Wait for review and the next ticket assignment before continuing.

## 3. Code Quality

- Use Python 3.11+ with **strict type hints on all functions**.
- Prefer small, modular functions over large monolithic ones.
- Use `pytest` for unit tests.
- Keep tests under `tests/` and evaluation fixtures under `evals/golden_dataset/`.

## 3.1 Testing Standards (harden beyond the happy path)

Issue acceptance criteria are a **floor**, not a ceiling. Prefer extensive, failure-oriented tests.

- **Test every constraint you declare:** For each `Field(...)` limit, custom validator, or invariant, add at least one failing-case test (empty string, `0`, negative, `None`, malformed type).
- **Round-trip serialized contracts:** Models that will parse LLM/API JSON must cover `model_dump_json()` → `model_validate_json()` (or equivalent) and assert equality.
- **Forbid unknown fields on LLM-facing schemas:** Use Pydantic `extra="forbid"` (or equivalent) and test that unexpected keys raise `ValidationError`.
- **Parametrize invalid inputs** where the same rule has multiple bad values (e.g. line numbers `0`, `-1`).
- **Cover defaults and omission:** Optional fields should be tested both when present and when omitted.
- **Protect architecture boundaries:** Assert scanner/schema modules do not import LLM SDKs.
- **Regression for bugs:** Every fixed bug gets a reproducing unit test before or with the fix.
- **Keep tests deterministic:** No live network/LLM calls in unit tests; mock non-deterministic boundaries.

## 4. Learning Notes

- Record concept Q&A (e.g., “what is a lexer?”) in `docs/adr/learning-notes.md` on `main`.
- That file is the project glossary; feature branches may not include it until rebased/merged with `main`.

## 5. GitHub Issue & PR Standards

* **Issue Creation:** When creating issues via `gh issue create`, always use Conventional Commit titles (`feat:`, `fix:`, `docs:`, `chore:`) and assign appropriate labels (`architecture`, `scanner`, `llm-pipeline`, `evals`, `good first issue`).
* **Issue Structure:** Every issue body must contain three sections: `## Context`, `## Technical Requirements`, and `## Acceptance Criteria` (including `pytest` verification).
* **Pull Requests:** Never push directly to `main`. Every PR must link to an issue using `Closes #<number>` in the description.
* **One issue per pull request:** Each pull request closes exactly one issue and contains only the changes for that issue. Do not batch unrelated or separately reviewable issues into one pull request.
* **Dependent issues:** If an issue depends on another issue that is not yet on `main`, branch from that predecessor, open the pull request against the predecessor branch, and retarget it to `main` after the predecessor merges. The pull request still closes only its own issue.

## 6. CI & Release Workflow (dev → staging → prod)

Map environments to quality gates (this repo is a library/CLI, not a long-lived game server):

* **Dev:** feature branch + local `pytest` / Ruff / mypy.
* **Staging:** pull request into `main`. GitHub Actions CI must be green before merge.
* **Prod:** `main` is releasable. Intentional releases use git tags (`vX.Y.Z`). Full golden evals are a production health signal (see Issue #10 / `evals` workflow).

Required CI on PRs (`.github/workflows/ci.yml`):

* Ruff lint + format check
* mypy on `src/` and `evals/`
* pytest (including architecture boundary tests)
* Secrets scan (Gitleaks)

Rules:

* Never bypass a failed CI check without an explicit developer OK for that merge.
* Unit tests must mock LLM/network calls; no live paid API calls in default CI.
* Do the budget arithmetic before adding metered live-LLM jobs.
* `main` requires branch protection. Required checks are `Lint, typecheck, test (3.11)`, `Lint, typecheck, test (3.12)`, and `Secrets scan`. Merges go through pull requests.
