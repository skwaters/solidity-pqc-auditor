---
name: Bug Report
about: Report incorrect scanner matches, schema validation failures, or LLM pipeline bugs
title: "fix: "
labels: ""
---

## Context
Describe the unexpected behavior, where it shows up in the PQC auditing pipeline (scanner, schemas, LLM, guardrails, or evals), and the impact.

## Technical Requirements
* Steps to reproduce
* Expected behavior
* Actual behavior
* Relevant file paths, sink patterns, or contract fixtures (if applicable)

## Acceptance Criteria
* [ ] Root cause identified and fixed without violating `AGENTS.md` separation of concerns
* [ ] Regression coverage added and passing via `pytest`
