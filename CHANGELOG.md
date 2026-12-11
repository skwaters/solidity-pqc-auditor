# Changelog

## 0.2.0

Adds a per-sink benchmark on code the scanner was not written against, and the scanner rules that benchmark called for.

- Held-out benchmark that scores the scanner per sink on 48 upstream files from 37 repositories, with hand-written labels: 92% recall (113 of 123 labelled sinks) and 99% precision (113 of 114 findings).
- Four indirect sink kinds: ERC-1271 calls, ERC-2612 and DAI-style permits, ERC-721 permits, and Permit2 calls. The scanner now reports 12 kinds.
- Precompile calls are matched by the address argument in any notation: hex, decimal, `address(N)` or a named constant.
- Library verification calls attached with `using ... for`, and calls into Solady, WebAuthn and FreshCryptoLib.
- ERC-1271 and permit calls written in assembly, found by the selector stored where the call input starts.
- Constants that a relative import brings into a file are resolved, so a precompile address or selector defined in another file is followed.
- Tracked corpus widened from 7 to 31 sources, each pinned to an upstream revision, with 42 stored findings.
- Golden fixtures for ERC20Permit and CompatibilityFallbackHandler, and an optional live LLM evaluation harness.
- Website published on GitHub Pages. The homepage lists every sink kind from the scanner's rule tables and shows benchmark figures generated from the evals.
- MCP server installable as a command.
- MIT LICENSE file, and branch protection on `main` with required CI checks.

## 0.1.0

First tagged release of the Solidity cryptographic dependency auditor.

- Deterministic sink scanning with comment stripping and line-accurate citations.
- Strict audit schemas, LLM classification, and citation guardrails.
- CLI, directory discovery, Markdown reports, and the thin HTTP API.
- Full-mode classification with context tools, reference notes, investigation, and stored-finding retrieval.
- Golden evals for SignatureChecker, RSA, BN254 pairing, BLS12-381, and modexp fixtures.
- Tracked corpus expansion using recorded npm weekly downloads.
- Website auditor scans submitted to the local HTTP API.
- Pinned seed corpus, stored findings index, MCP handlers, and the static website.
