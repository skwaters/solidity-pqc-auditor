# PQAI Ethereum & AI Engineering Learning Notes

Living glossary for concepts learned while building this project.  
**Path:** `docs/adr/learning-notes.md` (on `main`; not present on feature-only branches like `feat/issue-1-sink-scanner`).

## 1. AI System Architecture
* **Deterministic vs. Non-Deterministic Code:** Deterministic code (traditional Python/TS, regex, AST parsers, database queries) always produces the exact same output for a given input at zero token cost. Non-deterministic code (LLM calls) relies on probabilities and is reserved for semantic reasoning, classification, and summarization.
* **Static Analysis "Sinks":** A sink is the exact line of code where sensitive or risky operations execute (such as a cryptographic verification call). Deterministic scanners locate sinks and slice surrounding context windows so LLMs do not suffer from context rot.
* **Pydantic & Structured Outputs:** Pydantic is an open-source Python data-validation library. Defining a Pydantic `BaseModel` forces an LLM to return valid JSON matching exact field names and types, eliminating unstructured conversational hallucinations.
* **Domain-Specific Enums:** Restricting schema fields to hardcoded Ethereum categories (e.g., `AUTH_SIGNER`, `ZK_PROOF`) prevents the LLM from inventing vague or inconsistent labels.
* **`extra="forbid"`:** Pydantic config that rejects JSON keys not declared on the model. Critical for LLM outputs so hallucinated fields cannot silently pass validation.
* **JSON round-trip testing:** Serialize a model to JSON and parse it back (`model_dump_json` → `model_validate_json`). If equality breaks, the schema is not safe for LLM/API boundaries yet.
* **Acceptance criteria are a floor:** Ticket checklists prove minimum behavior; hardened suites also prove empty strings, invalid citations, unknown enums, omitted defaults, and architecture import boundaries.

## 2. Ethereum & Post-Quantum Cryptography
* **EOA (Externally Owned Account):** A standard user wallet controlled by a single private key (e.g., MetaMask), unlike a smart contract wallet (e.g., Safe) controlled by code.
* **ECDSA & `ecrecover`:** ECDSA (Elliptic Curve Digital Signature Algorithm) proves wallet ownership using secp256k1 keys. `ecrecover` is a built-in Solidity function that takes a message hash and signature `(v, r, s)` and returns the signer's public Ethereum address.
* **EVM Precompile Addresses:** Reserved shortcut addresses (`0x01` through `0x11`) that execute heavy cryptographic math directly in fast native node client code (Go/Rust/C++) rather than slow EVM bytecode. Key precompiles include `0x01` (`ecRecover`), `0x05` (`modexp` for RSA), and `0x06`–`0x08` (`bn256` elliptic curve operations).
* **Elliptic Curve Pairings:** A specialized math operation mapping two elliptic curve points to a third target group. Smart contracts call pairing precompiles (`0x06`–`0x08`) to verify Zero-Knowledge proofs (ZK-SNARKs) on-chain.
* **Asymmetric vs. Symmetric Quantum Risk:** Asymmetric cryptography uses public/private key pairs whose algebraic structure can be broken by a quantum computer running Shor's algorithm to derive private keys from exposed public keys. Symmetric primitives (like `keccak256` hashes) lack this algebraic trapdoor and remain secure against quantum attacks (Grover's algorithm) simply by using larger bit lengths.

## 3. Target Repositories for Golden Dataset
* **OpenZeppelin (`OpenZeppelin/openzeppelin-contracts`):** `contracts/utils/cryptography/ECDSA.sol`, `SignatureChecker.sol`, `P256.sol`, `RSA.sol`, and `contracts/token/ERC20/extensions/ERC20Permit.sol`.
* **Safe (`safe-global/safe-smart-account`):** `contracts/Safe.sol` (`checkSignatures` / `checkNSignatures`) and `contracts/handler/CompatibilityFallbackHandler.sol`.

## 4. Parsing & Scanner Internals
* **Lexer (lexical analyzer):** A lexer reads source text character by character and classifies spans into categories (“kinds of text”) such as code, string literal, line comment, or block comment. It does **not** yet understand full language grammar (that’s a parser). Think of it as: “What *kind* of character run am I inside right now?”
* **Parser vs. Lexer:** A lexer produces tokens/regions; a parser consumes those tokens to build structure (an AST — abstract syntax tree). Our Ticket #1 scanner uses a small hand-written lexer-style state machine, then regex — not a full Solidity parser.
* **Why our scanner needs a lexer-style pass:** Matching `ecrecover` with regex on raw files would also hit comments (`// ecrecover`) and import strings (`".../ECDSA.sol"`). `_transform_source` in `sink_scanner.py` walks the file, tracks states (`in_block_comment`, `string_delimiter`), blanks comments/strings, and **keeps newlines** so original line numbers stay aligned for citations.
* **State machine:** Logic that is always in exactly one mode (e.g., normal code vs. inside `/* */`) and switches modes when it sees markers like `//`, `/*`, `*/`, `"`, or `'`.
* **Context window / slicing:** After a sink is found on line N, copy lines `[N-window, N+window]` from the **original** file. That isolated snippet is what a later LLM stage should see, instead of the whole repo (ADR-001).

## 5. LLM Classifier Vocabulary (Issue #9 / PR #14)
* **`ecrecover`:** Built-in Solidity helper (also EVM precompile `0x01`) that takes a message hash plus signature parts `(v, r, s)` and returns the Ethereum address that signed that hash. Used to prove “this wallet authorized this message.” Quantum-relevant because it relies on classical ECDSA over secp256k1.
* **`ClassificationPayload`:** The *small* Pydantic model for what the LLM is allowed to return: `usage_category`, `migration_difficulty`, `rationale`, `migration_guidance`. Named “payload” because it is the data package carried from the model response into our code—not the full audit finding.
* **Usage / migration fields:** The semantic fields inside that payload. **Usage** = *why* the sink appears in business logic (e.g. `AUTH_SIGNER_CHECK` vs `ZK_PROOF_VERIFICATION`). **Migration** = how hard it looks to move off quantum-vulnerable crypto (`LOW` / `MEDIUM` / `HIGH` / `UNKNOWN`) plus short guidance text. Scanner fields (file, line, snippet) stay deterministic and are *not* LLM fields.
* **Client (LLM client):** The object that actually sends a prompt to a model and returns text (`complete(prompt, model=...)`). Production uses `OpenAICompatibleClient`; tests use a fake `ScriptedClient`. The classifier depends on the *interface*, not a specific vendor.
* **Dependency inversion (here):** High-level logic (`classify_sink`) depends on an abstract `LLMCompletionClient` protocol instead of hard-coding OpenAI. That lets CI inject a mock client with canned JSON—so tests never need a real `LLM_API_KEY` or network call.
* **Model routing:** Choosing a cheap/fast model for simple library recovers (`ecrecover`, `ECDSA.`, …) and a stronger reasoning model for assembly/precompile-heavy windows.
* **Citation guardrails:** Deterministic checks that a finding’s `line_number` and `sink_line` match the `.sol` file verbatim (and that the sink appears in `context_window`). Retries classification when citations fail; never trusts the LLM alone for line references.
* **Recall vs false positives (evals):** Recall = share of expected vulnerable fixtures the scanner correctly flags. Control false-positive rate = share of known-clean fixtures (e.g. ERC-20) that incorrectly get findings.

## 6. Product Surface: Pipeline vs Evals vs HTTP API
* **Audit pipeline (product path):** The ordered stages that turn user input into an audit result for a real contract: **scan → classify → citation guardrails → `AuditReport`**. This is the “do an audit” path. It is *not* the same thing as evals.
* **Evals / grading (quality path):** A separate offline harness (`evals/run_eval.py`) that runs the scanner (and citation checks) against **golden fixtures**, scores recall / false positives / citation accuracy, and can update README metrics. Evals *measure* the engine; the pipeline *uses* the engine for a customer/dev request.
* **Prompting:** Only one stage of the pipeline (the LLM classifier). Scanner and guardrails do not prompt models.
* **HTTP API wrapping:** A small web server (e.g. FastAPI) whose routes call the **same pipeline function** the CLI calls. Example: `POST /audit` with Solidity source → JSON `AuditReport`. “Wrapping” means the API is a thin shell around existing Python functions—not a second implementation of scanning/classification. A website then talks to that API instead of importing repo internals.
* **Why CLI/pipeline before website:** CLI and API both become clients of one core. The website stays UI (upload, render findings) and does not reimplement crypto detection logic.

## 7. Corpus, Tools, Retrieval, MCP, and Bounded Agents
* **Corpus:** A collected body of source material treated as one set. Here it is the pinned group of public Solidity sources scanned proactively, starting with widely used fixtures such as OpenZeppelin ECDSA and Safe.
* **Findings index:** Stored scan results for corpus entries, keyed by corpus id, revision, file, and line. Public counts must come from this stored index.
* **Tool use:** The model may request a named action; application code executes it. Classification tools here are read-only and limited to the audited file. Scanner citations remain authoritative.
* **Retrieval-augmented guidance:** Migration notes are looked up from a curated local set and identified by stable note ids. Retrieved text must not replace file path, line number, or snippet citations.
* **MCP (Model Context Protocol):** A client interface that lets assistants call tools. The MCP server wraps the existing audit pipeline and stored index search; it does not reimplement sink detection.
* **Bounded agent / investigation loop:** A short loop that may call only allowlisted tools, stops at a step limit, and must still emit a schema-valid classification whose citations match the source.
* **No named sinks share:** The website proportion bar reports the share of successfully scanned tracked repositories whose latest scan found no named sinks. That scanner result is not a full security proof.
* **Published usage threshold:** Corpus expansion admits a public source when a recorded usage measurement meets the published minimum. The current rule uses npm weekly downloads of the publishing package, with a minimum of 10000.
* **Website audit request:** The Auditor page sends Solidity source to `POST /audit`. The API runs the same scan-only pipeline as the CLI and returns cited findings.
