# ADR-001: Deterministic Slicing Before LLM Classification

## Context
Smart contract repositories contain thousands of lines of boilerplate, interfaces, and test fixtures. Passing entire Solidity repositories into an LLM causes context rot, high token costs, and missed cryptographic vulnerabilities.

## Decision
We will separate static detection from semantic analysis:
1. **Deterministic Layer (Python):** Scan `.sol` files using regex/AST rules to detect known quantum-vulnerable sinks (`ecrecover`, `ECDSA`, `P256`, `RSA`, and EVM precompiles `0x01`, `0x05`-`0x08`, `0x0b`-`0x11`) and slice a +/- 15-line context window around each match.
2. **Probabilistic Layer (LLM):** Pass only the isolated context windows to the LLM to classify business-logic impact and migration paths.

## Consequences
* **Pros:** 100% recall on known sink patterns at zero token cost, drastically reduced latency, and isolated context windows that prevent LLM distraction.
* **Cons:** Requires maintaining an accurate list of Solidity sink patterns and handling multi-line assembly calls carefully.
