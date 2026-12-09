# Solidity Cryptographic Dependency Auditor — Agent Operating Rules

These rules apply to all work on this project across sessions.

## 1. Architecture Split

Keep **deterministic static analysis** completely separate from **non-deterministic LLM calls**.

- The scanner module (`src/scanner/`) must remain fully deterministic.
- Never mix LLM SDK imports into the scanner module.
- LLM integration lives only under `src/llm/`.
- Shared data contracts live under `src/schemas/`.

## 2. Ticket-Driven Execution

Only implement the exact ticket assigned.

- Do not scaffold unrequested UIs, databases, or extra features.
- Do not expand scope beyond the current ticket's acceptance criteria.
- Wait for review and the next ticket assignment before continuing.

## 3. Code Quality

- Use Python 3.11+ with **strict type hints on all functions**.
- Prefer small, modular functions over large monolithic ones.
- Use `pytest` for unit tests.
- Keep tests under `tests/` and evaluation fixtures under `evals/golden_dataset/`.

## 4. Learning Notes

- Record concept Q&A (e.g., “what is a lexer?”) in `docs/adr/learning-notes.md` on `main`.
- That file is the project glossary; feature branches may not include it until rebased/merged with `main`.

## 5. GitHub Issue & PR Standards

* **Issue Creation:** When creating issues via `gh issue create`, always use Conventional Commit titles (`feat:`, `fix:`, `docs:`, `chore:`) and assign appropriate labels (`architecture`, `scanner`, `llm-pipeline`, `evals`, `good first issue`).
* **Issue Structure:** Every issue body must contain three sections: `## Context`, `## Technical Requirements`, and `## Acceptance Criteria` (including `pytest` verification).
* **Pull Requests:** Never push directly to `main`. Every PR must link to an issue using `Closes #<number>` in the description.
