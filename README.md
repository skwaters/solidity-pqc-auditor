# solidity-pqc-auditor

**PQC Auditor scans Solidity for the signature checks and precompile calls that rest on elliptic curves, pairings or RSA, and cites each one by file and line.** A language model, held to a strict schema, then classifies each finding by how the contract uses it and how hard it is to migrate.

**Live site: [skwaters.github.io/solidity-pqc-auditor](https://skwaters.github.io/solidity-pqc-auditor/)**. Paste a contract into the Auditor page and it is scanned in your browser. Nothing is uploaded.

<a href="https://skwaters.github.io/solidity-pqc-auditor/"><img src="docs/images/homepage.png" alt="The PQC Auditor homepage. The headline reads: Find signatures quantum computers can break. Beside it, a sample finding marks ecrecover on line 148 of ECDSA.sol." width="100%"></a>

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

## Overview

As Ethereum prepares for Post-Quantum Cryptography (PQC) upgrades—including account abstraction migrations, `leanXMSS`, and `leanSPHINCS`—application and protocol developers need automated tooling to identify where existing smart contracts rely on quantum-vulnerable primitives (`secp256k1`/`ecrecover`, `P256`, `RSA`, and `BN254`/`BLS12-381` pairings).

Rather than passing entire repositories into an LLM, `solidity-pqc-auditor` enforces a strict two-stage pipeline:
1. **Deterministic Sink Detection:** Pure-Python static rules scan Solidity files, strip comments while preserving line numbers, locate cryptographic sinks, EVM precompile calls and signature checks that another contract performs, and extract isolated context windows. The kinds are listed under [What the scanner reports](#what-the-scanner-reports).
2. **Constrained Semantic Classification:** An LLM constrained by strict Pydantic schemas classifies each isolated context window by business-logic usage (e.g., user authentication vs. ZK proof verification) and recommends concrete remediation paths.

## Architecture

```text
[Solidity Repo / .sol]
        │
        ▼
┌───────────────────────────────────────────┐
│  1. Deterministic Scanner (Pure Python)   │ ──► No model call, \$0 token cost
│     • Comment stripping & line tracking   │
│     • Regex sink & precompile match       │
│     • +/- 15-line context slicing         │
└───────────────────────────────────────────┘
        │
        ▼
┌───────────────────────────────────────────┐
│  2. Semantic Classifier (LLM + Pydantic)  │ ──► Enforces domain enums & model routing
│     • Usage & coupling classification     │
│     • PQC migration difficulty scoring    │
└───────────────────────────────────────────┘
        │
        ▼
┌───────────────────────────────────────────┐
│  3. Deterministic Guardrails              │ ──► Blocks fabricated line numbers/snippets
│     • Verbatim snippet & line validation  │
└───────────────────────────────────────────┘
```

### What the scanner reports

A finding carries one of the pattern labels in the last column. The table is generated from the scanner's rule tables:

<!-- sink-kinds:start -->
| Sink kind | What is reported | Pattern labels |
| :--- | :--- | :--- |
| `ECRECOVER` | The ecrecover builtin, or a low-level call to precompile 0x01. It recovers the signer of a secp256k1 signature. | `ecrecover`, `0x01` |
| `ECDSA` | A recover or tryRecover call on an ECDSA library such as OpenZeppelin or Solady, called by name or attached with a using directive. | `ECDSA.` |
| `SIGNATURE_CHECKER` | An isValidSignatureNow call on OpenZeppelin SignatureChecker or Solady SignatureCheckerLib. These accept both account and contract signers. | `SignatureChecker.`, `SignatureCheckerLib.` |
| `P256` | A low-level call to precompile 0x100, a verification call on a P256, WebAuthn or FreshCryptoLib library, or a P-256 verification function the file defines. Passkey signatures use this curve. | `P256.`, `WebAuthn.`, `FCL_ecdsa.`, `verifyNative`, `verifySolidity`, `P256.verify`, `P256.recovery`, `0x100` |
| `RSA` | A PKCS #1 verification call on the OpenZeppelin RSA library. | `RSA.` |
| `BN254_PRECOMPILE` | A low-level call to precompile 0x06, 0x07 or 0x08: point addition, scalar multiplication and the pairing check. Groth16 and PLONK verifiers use them. | `0x06`, `0x07`, `0x08` |
| `BLS12_PRECOMPILE` | A low-level call to a precompile from 0x0b to 0x11, the BLS12-381 operations that EIP-2537 added. | `0x0b`, `0x0c`, `0x0d`, `0x0e`, `0x0f`, `0x10`, `0x11` |
| `MODEXP_PRECOMPILE` | A low-level call to precompile 0x05. RSA verification and the field arithmetic in curve libraries are built on it. | `0x05` |
| `ERC1271` | An isValidSignature call to another contract, written as a Solidity call, through an ABI encoder, or in assembly. The signer contract chooses the scheme. | `isValidSignature` |
| `ERC2612_PERMIT` | An ERC-2612 or DAI-style permit call that passes v, r and s, so the token checks a secp256k1 signature. | `permit` |
| `ERC721_PERMIT` | A permit call for one token ID that passes v, r and s, as Uniswap v3 positions do. | `ERC721.permit` |
| `PERMIT2` | A permit, permitTransferFrom or permitWitnessTransferFrom call to Permit2, which checks the owner's signature. | `Permit2.` |
| `ERC4337_VALIDATION` | A validateUserOp call on an account or a validatePaymasterUserOp call on a paymaster, as an ERC-4337 EntryPoint makes. The contract called approves for itself and chooses the scheme. | `validateUserOp`, `validatePaymasterUserOp` |
| `ERC4337_AGGREGATOR` | A validateSignatures call on an ERC-4337 aggregator, which checks the signatures of several user operations at once with a scheme of its own. | `validateSignatures` |
<!-- sink-kinds:end -->

After a change to the scanner rules or the kinds, regenerate this table and the copy the website shows:

```bash
python -m pipeline.sink_catalog
```

The scanner does not find every sink of these kinds. The [held-out benchmark](#held-out-benchmark) measures what it misses.

### Which signers a check accepts

Each finding also carries `signer_support`: whether the check can be passed by the holder of a secp256k1 key, by a contract signer, or by either. `ecrecover` and the ECDSA libraries return an address derived from a secp256k1 public key, so a contract account can never be the signer they recover. An ERC-1271 call asks the signer contract, which chooses its own scheme. An account that verifies another signature scheme in a contract can pass the second kind of check and not the first.

| Value | Meaning |
| :--- | :--- |
| `KEY_ONLY` | An external or public function of a contract reaches this key recovery and reaches no ERC-1271 check, or none for the same signer. Also an `ecrecover` call whose hash or `s` is worked out with `mulmod` and whose hash is not a literal zero: it checks an equation on a secp256k1 key, as Chainflip's `KeyManager` verifies a Schnorr signature and Chainlink's VRF verifies a proof. Its note says so and names no recovered signer. |
| `CONTRACT_ONLY` | An external or public function reaches this ERC-1271 check and reaches no key recovery, or none for the same signer. |
| `KEY_OR_CONTRACT` | The call accepts either, as a signature checker library and Permit2 do, or the code that reaches the line also reaches a check of the other kind that is not shown to be for another signer. |
| `CONTRACT_FIXED_LENGTH` | A contract signer is asked, but the code hands it a signature that can only be 64 or 65 bytes long: one packed from `r`, `s` and `v` (or `r` and `vs`), or one the function requires to have that length. ERC-1271 takes a signature of any length, so the limit is in this code. An ML-DSA-44 signature is 2,420 bytes, so a signer contract that verifies one cannot be handed it here. This replaces `KEY_OR_CONTRACT` or `CONTRACT_ONLY` on the line, and on a key recovery whose own function asks a contract only in this way. |
| `CALLERS_UNKNOWN` | No external or public function in the file reaches the line, as in a library scanned on its own. |
| `NOT_REACHED` | In the sources of a deployed contract, no external or public function of that contract reaches the line. The code is in the published set and the contract does not call it. This is asked first, so it is the answer whatever the line itself would accept. |
| `CALLEE_DECIDES` | `v`, `r` and `s` are passed to the `permit` of another contract, which decides how to check them. |
| `NOT_APPLICABLE` | The call works on a key, a proof or a number passed to it: P-256, RSA, pairings and modular exponentiation. No account is recovered or asked. Also an `ecrecover` call whose hash is a literal zero: it multiplies a curve point, as `ecmulVerify` does in Chainlink's VRF, and anyone can work that product out. |
| `NOT_ASSESSED` | The function the line belongs to could not be determined. |

`signer_note` gives the reason in a sentence and names the function. The scanner works the answer out on its own: it finds the function each finding is in, follows calls between the functions of the file, and asks which external and public functions reach the line. In full mode the model is not asked for the answer and cannot change it.

What the answer cannot see:

- **One file at a time, except for a deployed contract.** For a path or pasted source, a check in a helper whose callers are in another file is `CALLERS_UNKNOWN`. For a contract scanned by its address, calls are followed across its whole source set, and the entry points are the functions of the deployed contract and of the contracts it inherits.
- **Calls are matched by name and by the number of arguments.** A call reaches the functions of its name that have as many parameters as it has arguments, so an overload with another number of parameters is left out and one with the same number is included: the types of the arguments are not read. A call written on a value, such as `signer.f(a)`, also reaches a library function with one parameter more, which is how `using L for T` passes the value. Arguments named in braces, as in `f({a: 1})`, count as their names. Call options, as in `this.f{value: 1}(a)`, are stepped over on a call to the contract itself; on any other call they mark a call to another contract, which is not followed. `f(...)`, `this.f(...)` and `super.f(...)` are followed into a contract, and `Name.f(...)` into the contract or library called `Name`. A call on anything else, such as `token.f(...)`, is how a call to another contract is written, so it is followed only into a library. A call through a function pointer or a `delegatecall` is not followed.
- **Inheritance is read by name.** A function of an inherited contract stops being an entry point when a nearer contract defines one of the same name and parameter types. "Nearer" counts steps in the inheritance lists, which is not always the order the compiler uses.
- **Two checks in one function are told apart only by the names of their signers.** A function that recovers one party's key and asks another party's contract gets `KEY_ONLY` and `CONTRACT_ONLY` when each check names its signer as a plain name, such as `u.signer` and `u.target`, and the names differ. A local copy such as `address who = u.signer;` counts as the name it copies. The two lines stay `KEY_OR_CONTRACT` when a signer is a call result or an array element, when the function assigns to the name anywhere but where it declares it or writes to one of its fields, when one name is worked out from the other, as in `address wallet = wallets[owner];`, or when the two checks are in two helpers. The reading goes by names and not by values. A function that gives one account two unrelated names is read as checking two parties, and so is a function whose callers pass one account under two parameter names.
- **A call that accepts either kind stands alone.** It does not count as the contract half of a separate key recovery in the same function.
- **A fixed signature length is read from three shapes only.** `abi.encodePacked` or `bytes.concat` of values named `r`, `s`, `v` or `r`, `vs`, written in the call or in the one `bytes memory` declaration of the name the call is given; a signature checker call that ends with `v, r, s` or `r, vs` in place of a signature, as two overloads of Solady's `SignatureCheckerLib` do; and `require(name.length == 65, ...)` or `if (name.length != 65)` followed by `revert` or `return`, as a statement at the top level of the function, before the check, on a name the function never writes to. The reading goes by those names: an underscore before or after is allowed and so is one cast, and values under any other names are not seen. A length required inside a branch, in a modifier or in another function is not read, and neither is an ERC-1271 call made with `staticcall`. Each of those leaves the line `KEY_OR_CONTRACT` or `CONTRACT_ONLY`, so those two answers do not promise that a long signature gets through. A key recovery is changed only by contract checks in its own function: one it reaches through a call is not counted. A contract signer handed 65 bytes can still approve in a way that does not read the signature, such as a hash it stored beforehand. The answer does not look for that.
- **Curve arithmetic done with `ecrecover` is recognised by two shapes only.** A literal zero hash is a point multiplication and is not applicable. A hash or `s` worked out with `mulmod` is an equation on a key and is a key check, whether it verifies a Schnorr signature or a proof. The scanner does not tell those two apart, and it would take the opening of a commitment, which needs no key, for a key check as well. Arithmetic written any other way is read as an ordinary key recovery.

The answer agrees with 68 of 68 hand labels: every finding in the held-out and untouched sources that recovers a key, asks a contract signer or calls a signature checker library (`evals/signer_support_labels.json`). The labels were written by reading each file, and committed, before the answer was first run on those sources. Four of the 68 are the exception: they were changed to `CONTRACT_FIXED_LENGTH` when that answer was added, after the scanner's answer for those lines was seen, so 64 labels are a check made beforehand and 4 are not. The labels record what the definition above gives for a file on its own. They do not record whether a contract account can use the deployed system, which depends on code in other files.

### What a key-only check would need

A `KEY_ONLY` check has to change before its signer can move to another scheme. What the change is depends on two things in the source, and the scanner reads both for a key recovery. No model is asked.

| Field | Value | Meaning |
| :--- | :--- | :--- |
| `expected_signer` | `NAMED` | The recovered address is required to equal one plain name, as in `require(ECDSA.recover(digest, signature) == validator)`. The code holds an address before it checks, so that address could be asked through ERC-1271. |
| | `FROM_SIGNATURE` | The recovered address is used to look something up, as in `s_oracles[signer]`, and is required to equal no name. Only the signature says who signed, so there is no address to ask until a call names one. |
| `signature_form` | `BYTES` | The recovery is given one `bytes` parameter of the function, which can be of any length. |
| | `FIXED_VALUES` | The recovery is given two `bytes32` parameters of the function, or elements of `bytes32[]` parameters, as `r` and `s`. A call to the function cannot carry a longer signature. |
| both | `NOT_READ` | The scanner did not read it. This is the value on every finding that is not `KEY_ONLY`. |

`key_check_note` puts the two together in a few sentences and names the function, the signer and the parameters. It is empty when neither field was read. The website shows it under "What a fix needs" and shows no row where it is empty.

The four cases call for different work. OpenZeppelin's `ERC20Permit.permit` names `owner` and takes `r` and `s`, so it can ask `owner` through ERC-1271 once it has a parameter that carries a signature of any length. thirdweb's `Forwarder.verify` names `req.from` and takes `bytes`, so it can ask with the parameters it has. Chainlink's `OCR2Base.transmit` looks the recovered address up in `s_oracles` and takes `rs` and `ss`, so a call would have to say who each signer is and carry longer signatures, and neither fits in its parameters.

Of the 11 `KEY_ONLY` findings in the tracked sources, 8 have a note: both fields were read on 5, and one field on 3. Each of the 11 was checked against its source by hand.

**The check, rewritten.** Where the signer is `NAMED` and the signature arrives as `BYTES`, the check can ask the signer with what the function already has, and the scanner writes that call in the code's own names (`key_check_call`). For Hyperlane's `ValidatorAnnounce.announce` it is `SignatureChecker.isValidSignatureNow(_validator, _announcementDigest, _signature)`, in place of the recovery on line 74 and the `require` that compares its result with `_validator`. The call is OpenZeppelin's, which takes the signer's address, the hash and the signature as bytes, in that order. The website shows the sentence under "The check, rewritten" and shows no row where there is none. It is written for 2 of the 45 findings in the tracked sources, and both were read against their source. The guidance step is given the call for those findings, and guidance that writes an `isValidSignatureNow(...)` call other than the scanner's, or writes one with a stand-in name and does not say what the name stands for, is refused ([what that did to the two texts](evals/guidance/README.md#the-check-the-scanner-rewrote-given-to-the-step)).

The scanner writes the call only where nothing has to be guessed:

- **The hash is quoted only when it is one plain name**, such as `digest` or `req.hash`. thirdweb's `Forwarder.verify` builds its hash inside the call, so its sentence uses the stand-in `digest` and says that it stands for the hash the recovery is given now.
- **No call where the recovered address is used for anything else**: passed on, stored, returned, logged, compared with a second name, or declared in a tuple beside an error. Replacing the recovery would leave that use without a value.
- **No call where a name is longer than 64 characters**, since a cut name is not the code's own.
- **A function declared `pure` is told it has to become `view`**, because the call can call the signer.
- **What the call does not settle.** The scanner matches `recover` by name and does not check that it is an ECDSA library's, or that the hash is a `bytes32`. It does not compile the result. `ECDSA.recover` reverts on a malformed signature and `isValidSignatureNow` returns `false`, so a function that returns the comparison answers `false` where it reverted before. And it rewrites one check: whether the rest of the system can work with a signer that is a contract is not read.

A wrong answer is worse here than none, so the reader gives up early. What it does not read:

- **A comparison with anything but a plain name or `address(0)`**, such as an element of a list (`signer != validators[i]`).
- **A comparison whose statement it cannot place.** `==` counts as a requirement in `require`, `assert` and `return`, and `!=` counts in an `if` that is followed by `revert` or `return`. The other way round is a refusal, as a duplicate check is, and names no expected signer. A comparison kept in a `bool` is not read.
- **A recovered address used in two ways**: required to equal a name and also used to look something up, or compared with two names.
- **A recovered address that is passed to another function or returned**, and a recovery whose result is not kept in one local that is given a value once.
- **A signature that reaches the recovery as anything but the function's own parameters**, such as a field of a struct or a local split from `bytes`, and a recovery in a function that cannot be called from outside.
- **What the note does not say.** It says what the interface can carry and whom the check could ask. It does not say whether the deployed contract can be changed, what a passing signature allows, or how a contract signer would be told apart from a key holder.

### Which check is tried first

A line answered `KEY_OR_CONTRACT` also carries `signer_order`. Two contracts that both accept a key holder or a contract signer can differ in a way that matters for moving off ECDSA.

| Value | Meaning |
| :--- | :--- |
| `KEY_FIRST` | The key recovery comes before the ERC-1271 check, and no test of an account's code comes before it. A key holder's signature passes whether or not the address has code. An account that keeps its key after it gets code, as EIP-7702 allows, is still open to that key at this contract. OpenZeppelin's `SignatureChecker` before 5.1 and Seaport are written this way. |
| `CODE_FIRST` | A test of an account's code comes before both checks, as where an address with code is asked through ERC-1271 and its key is not tried. OpenZeppelin's `SignatureChecker` since 5.1, Solady's `SignatureCheckerLib` and USDC are written this way. |
| `NOT_READ` | No order was read. Every finding with another answer has this value. |

The order is read in the function where the two checks come together: one with a line that leads to a key recovery and no ERC-1271 check, and another line that leads to an ERC-1271 check and no key recovery. A line that calls such a function gets its order, also through functions that only pass the call on. `signer_note` names the function.

What the order cannot see:

- **What the test guards.** A test of an account's code is `.code.length`, `.codehash`, `extcodesize`, `extcodehash`, `isContract(...)`, or a call to a short function that holds one of these and leads to no check. One written before both checks makes `CODE_FIRST`, whichever account it is about and whatever it decides. A contract that tests the code and still falls back to the key would be read as `CODE_FIRST`.
- **Two checks on one line**, as in a ternary, are not put in order.
- **A contract check that comes first with no test of the code**, as where a byte of the signature chooses the check, is `NOT_READ`. The Safe is written this way.
- **A check chosen by a byte of the signature is read by the order its branches are written in.** Where the signature says which check runs, as in `if (kind == 1) { ...ecrecover... } else if (kind == 2) { ...isValidSignature... }`, neither check is tried before the other. The scanner still answers `KEY_FIRST` when the key branch is written first, and `NOT_READ` when the contract branch is. What `KEY_FIRST` warns of holds for such code: a key holder's signature passes whether or not the address has code. The words of the note, "tries the key first", do not describe it.
- **A checker that is not in the sources** leaves the line that calls it `NOT_READ`. A deployed contract's source set holds its libraries, so this is a limit of scanning one file.
- **A call that can mean many functions** is followed into at most 32 of them.

### Hostile input

The scanner is written to be safe to run on text from a stranger. It never executes or compiles what it reads, and its running time grows in proportion to the size of the input, whatever the input holds. A 1 MB file of unclosed brackets, nested calls or unterminated statements is scanned in under a second.

To keep that guarantee, the limits in `src/scanner/limits.py` bound what one piece of syntax can cost. A call whose brackets are more than 20,000 characters apart is not read, and a pointer, selector or address expression longer than 256 characters is not resolved. The longest call in the tracked, golden and held-out sources spans about 1,300 characters and the longest such expression about 80.

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/skwaters/solidity-pqc-auditor.git
cd solidity-pqc-auditor

# 2. Set up a virtual environment and install the package (editable)
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 3. Configure environment variables (needed for --mode full)
cp .env.example .env
# Add your LLM_API_KEY inside .env

# 4. Run unit tests
pytest

# 5. Audit a single Solidity file (deterministic scan; no LLM)
pqc-audit path/to/Contract.sol --mode scan-only

# 6. Audit a directory (skips node_modules, lib, out, cache, .git, …)
pqc-audit path/to/contracts --mode scan-only --format json

# 7. Human-readable Markdown report
pqc-audit path/to/contracts --mode scan-only --format markdown --out audit.md

# 8. Full pipeline: scan → LLM classify → citation guardrails
pqc-audit path/to/Contract.sol --mode full --out report.json

# 9. Scan a deployed contract by its address (source fetched from Sourcify)
pqc-audit --address 0x000000000022D473030F116dDEE9F6B43aC78BA3

# 10. HTTP API (same pipeline)
pip install -e ".[api]"
uvicorn api.app:app --reload --port 8000

# 11. MCP stdio server for audit and stored-finding tools
pqc-audit-mcp
```

`scan-only` emits an `AuditReport` JSON with scanner citations and placeholder semantic fields (`OTHER` / `UNKNOWN`). `full` fills usage and migration fields via the guarded classifier and requires `LLM_API_KEY`. Directory mode reuses the same pipeline per `.sol` file and merges findings into one report.

### Scanning a deployed contract

`pqc-audit --address 0x...` scans a contract that is already deployed. It asks [Sourcify](https://sourcify.dev) for the contract's verified source, scans it in memory, and prints the same report as for a path. `--chain-id` names another chain (the default is 1, Ethereum mainnet). Each finding's `file_path` is the contract address, a colon, and the name of the source the finding is in.

- A published source set often holds more than the contract was compiled from, such as a second copy of a library. Only the sources that the contract's own source imports, directly or through other sources, are scanned. If one of those imports names no source in the set, every Solidity source is scanned and the summary says so.
- Imports are followed inside the set, including package imports, using the compiler remappings published with the contract.
- The signer answer of each finding is given from the deployed contract's own entry points (see [Which signers a check accepts](#which-signers-a-check-accepts)). The summary counts the sinks that the contract's functions do not reach, such as a check in a base contract that is imported for its type and not inherited.
- When Sourcify reports that the contract is a proxy, each implementation it names is fetched and scanned too, one level deep. `--no-implementations` turns that off. The summary lists an implementation that is not verified.
- Sourcify does not name an implementation for every contract that runs other code. When a fallback function of the contract, or of one it inherits, reaches a `delegatecall`, and no implementation was scanned or listed, the summary says that the code the calls are handed to was not scanned. The same is said when an implementation forwards in its turn. A contract that forwards from a named function only, or with `call`, is not seen to forward.
- Only scan-only mode is supported. Full mode checks each citation against a file on disk, and fetched source is never written to disk.
- The command exits with 5 when the contract is not verified on Sourcify, and with 6 when the request fails or the reply cannot be used.

Fetched source is untrusted. Requests go to one HTTPS host and a redirect is not followed. A reply must be for the address and chain that were asked for, hold a Solidity contract, and stay within the limits for untrusted source: 2,000 sources, 16,000,000 characters, and 1,000,000 characters in one source. No fetched name is used as a path, an error never repeats fetched text, the JSON report is written in plain ASCII with escapes, and the Markdown report shows control characters as a placeholder. The scanner reports what the published source contains. It does not check that the source is what the chain runs: Sourcify does that, and the summary says when its match covers the bytecode only.

The pinned seed corpus in `corpus/seed_manifest.json` remains the original four fixtures. The tracked corpus in `corpus/tracked_manifest.json` adds sources whose recorded npm weekly downloads meet the published minimum of 10000. Each tracked entry is one file from a package such as OpenZeppelin Contracts, Solady, Chainlink, Hyperlane, Axelar, EAS, thirdweb or Optimism. A file must carry a permissive licence, and it is chosen before the scanner is run on it. Tracked entries with a public upstream file scan the vendored source at the recorded commit. `corpus/usage_measurements.json` lists every package that was measured, including the ones that were not admitted. The website Findings page reads `website/data/findings_index.json`. After a change to the tracked manifest or the scanner rules, regenerate it with `python -m corpus.publish`.

The index gives each tracked source its upstream repository, path, tag and commit, and each finding the address of its line at that commit, so a reader can check a finding at its source. The vendored copy of a file has the SHA-256 recorded in `corpus/upstream_pins.json`, so its line numbers are the upstream ones. A link is built only from a GitHub repository address, a 40-character commit and a relative path of plain name characters. The command stops on anything else, and a stored index with any other address does not load. The index also holds a summary by package: sources, findings, and findings per sink kind. The one tracked entry with no upstream file, a local fixture, has no links and its own row in the summary.

The public site is published at `https://skwaters.github.io/solidity-pqc-auditor/`.

The Auditor page scans whatever is pasted into it, in the visitor's browser. It runs the Python files under `src/scanner/` themselves, on [Pyodide](https://pyodide.org/) (CPython compiled to WebAssembly), so the page and the command line cannot disagree. The pasted source is never uploaded. Because that source comes from strangers:

- The scan runs in a Web Worker. The page refuses source over 300,000 characters and stops a scan that runs past 10 seconds.
- The scanner applies its limits for untrusted source (see [Hostile input](#hostile-input)) and reports at most 500 findings.
- Results are written to the page as text, never as HTML, and every page carries a Content-Security-Policy that allows scripts and connections from the site only. A signer answer is shown only when it is one of the scanner's nine values.
- The Pyodide runtime (MPL-2.0) is served from the site at a pinned version. The deploy workflow downloads the release archive and refuses it unless the archive and each file in it match the SHA-256 values in `src/pipeline/web_runtime.py`.

The page shows each finding with the signers its check accepts and the reason, as the scanner gives them (see [Which signers a check accepts](#which-signers-a-check-accepts)). It scans one file, so a check in a library whose callers are in other files is shown as callers unknown.

After a change under `src/scanner/`, regenerate the copy of the scanner that the page loads and the stored results of its samples. To preview the Auditor page locally, fetch the runtime once (about 13 MB, not committed), then serve `website/` over HTTP:

```bash
python -m pipeline.web_scanner
python -m pipeline.sample_scans
python src/pipeline/web_runtime.py
python -m http.server 8765 --bind 127.0.0.1 --directory website
```

Sample files show a stored scan-only result until the first scan, and when the runtime cannot load. The stored results are in `website/data/sample_scans.json`. Each sample is scanned for it as the page scans pasted text, and a test fails when the file is out of step with the scanner.

**What the page says about usage and migration.** The page calls no model, for pasted code or for a sample.

- Migration difficulty is the scanner's wherever the scanner settles it: from its signer answer, or from the kind of line where no signer is checked (see [Whether a classification is right](#whether-a-classification-is-right)). That holds for any scan, pasted code included, and it covers every finding of the samples.
- A sample that has not been edited also shows a stored model answer: usage, the model's reason and guidance. The answers are in `website/data/sample_classifications.json`. The page shows one only when the SHA-256 of the source its own scan quotes equals the one stored with the answer.
- Pasted or edited source gets no model answer. Its usage reads "Needs full mode". Its migration is the scanner's, as above, and would read "Needs full mode" as well for a line the scanner settled nothing for.

16 of the 23 sample findings are also findings of the tracked corpus, in files with the same bytes. Those take the answer already stored for the Findings page, so the two pages say the same about the same line. Three of the samples are there to show a [key-only check](#what-a-key-only-check-would-need) in real code: Hyperlane's `ValidatorAnnounce.sol` and thirdweb's `Forwarder.sol`, where the scanner writes the check that would ask the named signer, and Chainlink's `OCR2Base.sol`, where the signer is known only from the signature and no such check can be written. The other 7 were classified on 23 December 2026 in 10 calls for $0.0098. Their guidance was written the same day in 9 more calls for $0.0267. One of those texts was rewritten on 26 December in 1 call for $0.0036, from what the scanner read about its key-only check, and again on 27 December in 2 calls, for $0.0037 and $0.0036, after the note on a token's own permit changed. Four were rewritten the same day in 4 calls for $0.0100, after the scanner began to settle the difficulty of a line that checks no signer. After a change to a sample, the scanner or the corpus answers, bring the file up to date (no call is made), and a test fails until that is done:

```bash
python -m llm.sample_classifier --refresh
```

A finding left without an answer needs a metered run, behind the same two switches as the corpus run:

```bash
PQC_LIVE_LLM_CLASSIFY=1 python -m llm.sample_classifier --live --budget-usd 0.25
```

The guidance shown is written by the guidance step, which is told the scanner's answer (see [Migration guidance](#migration-guidance)). It is still a model's writing: where it and the scanner's line differ, the scanner's line is the one the project stands behind.

### HTTP API examples

```bash
# Liveness
curl -s http://127.0.0.1:8000/health

# Audit a local path (scan-only)
curl -s http://127.0.0.1:8000/audit \
  -H 'Content-Type: application/json' \
  -d '{"path":"evals/golden_dataset/ECDSA.sol","mode":"scan-only"}'

# Audit inline Solidity source
curl -s http://127.0.0.1:8000/audit \
  -H 'Content-Type: application/json' \
  -d '{"source":"contract A { function f(bytes32 h,uint8 v,bytes32 r,bytes32 s) public pure returns (address) { return ecrecover(h,v,r,s); } }","file_name":"A.sol","mode":"scan-only"}'
```

Interactive docs: `http://127.0.0.1:8000/docs`.

Source sent in `source` is not trusted, so it is limited. The API refuses a `source` longer than 1,000,000 characters, a `file_name` longer than 255 and a `window_size` above 200 with status 422. It refuses a source whose report would hold more than 500 findings, or quote more than 5,000,000 characters of the source, with status 400. Imports in posted source are never followed. A path audited from the command line has no report limit.

The API is meant for the machine it runs on. It can read local Solidity files and, in `full` mode, spend your LLM budget, so it refuses any request that is not plainly local:

- `Host` must be `127.0.0.1`, `localhost` or `[::1]` (status 400). To serve it under another name, build the app with `create_app(allowed_hosts=[...])`.
- `Origin`, when a browser sends one, must be a page served from this machine (status 403).
- A `POST` must have the content type `application/json` (status 415).
- A request body may be up to 8 MiB (status 413).

A report for posted source names the file by `file_name`, never by a path on the server. A `file_name` with control characters is refused, and a validation error does not repeat the rejected input.

## Evaluation Benchmarks

Golden fixtures in `evals/golden_dataset/` (OpenZeppelin `ECDSA.sol`, Safe `Safe.sol`, `P256.sol`, `SignatureChecker.sol`, `RSA.sol`, `Groth16Verifier.sol`, `BLS12Verifier.sol`, `Modexp.sol`, `ERC20Permit.sol`, `CompatibilityFallbackHandler.sol`, and the `ERC20.sol` control):

| Metric | Target | Current |
| :--- | :--- | :--- |
| Deterministic sink recall | 100% | 100% |
| Control contract false positives | 0% | 0% |
| Citation line-number accuracy | 100% | 100% |

The golden recall figure is scored per file: a fixture counts as detected when the scanner reports at least one expected sink in it. These fixtures are also the files the scanner rules were written against.

### Held-out benchmark

`evals/heldout_dataset/` measures the scanner on upstream sources its rules were not written against. They come from 37 repositories, including Solady, Permit2, Seaport, Uniswap v4, 1inch, 0x Settler, Compound, Wormhole, Chainlink, Semaphore, SP1, and OpenZeppelin consumers. Every sink is labelled by hand and scored per sink: a finding counts only when its line and kind match a label. The labelling rules and limits are in `evals/heldout_dataset/README.md`.

<!-- heldout-benchmark:start -->
| Held-out metric | Result | Count |
| :--- | :--- | :--- |
| Sink recall | 92% | 113 of 123 labelled sinks reported |
| Sink precision | 99% | 113 of 114 findings match a label |
| Sources | 48 | 6 are controls with no sinks |

| Sink kind | Labelled | Reported |
| :--- | :--- | :--- |
| `BLS12_PRECOMPILE` | 12 | 12 |
| `BN254_PRECOMPILE` | 17 | 17 |
| `ECDSA` | 8 | 8 |
| `ECRECOVER` | 25 | 25 |
| `ERC1271` | 21 | 17 |
| `ERC2612_PERMIT` | 5 | 5 |
| `ERC721_PERMIT` | 5 | 3 |
| `MODEXP_PRECOMPILE` | 9 | 9 |
| `P256` | 5 | 3 |
| `PERMIT2` | 5 | 5 |
| `RSA` | 1 | 1 |
| `SIGNATURE_CHECKER` | 10 | 8 |
<!-- heldout-benchmark:end -->

The missed sinks are listed by kind and cause in `evals/heldout_dataset/README.md`. The largest group is calls to an ERC-6492 verifier contract, which the standard gives no fixed address or function name.

A precompile address or a selector is often a constant that another file defines. The scanner follows the relative imports of the file it scans and uses the constants they declare. It does not resolve imports through a remapping or a package name, or namespace imports. Source posted to the API as text is scanned on its own, without following imports.

```bash
python evals/run_heldout_eval.py
```

### Untouched split

`evals/untouched_dataset/` is a stricter check on a smaller set: 12 files from 12 repositories that are in none of the other sets. Each file was chosen, pinned and labelled before the scanner was first run on it. The files and labels were committed (`a3889c4`) before the commit that records the results. No file was dropped and no label was changed after the scan. The figures are reported apart from the held-out set and are not added to it.

The first run reported 21 of the 23 labelled sinks (91%), and 21 of its 22 findings matched a label (95%). One scanner rule has been changed since, with that result known, so the figures below are not a first-run measurement.

<!-- untouched-benchmark:start -->
| Untouched-split metric | Result | Count |
| :--- | :--- | :--- |
| Sink recall | 96% | 22 of 23 labelled sinks reported |
| Sink precision | 100% | 22 of 22 findings match a label |
| Sources | 12 | 2 are controls with no sinks |

| Sink kind | Labelled | Reported |
| :--- | :--- | :--- |
| `BN254_PRECOMPILE` | 3 | 3 |
| `ECDSA` | 3 | 2 |
| `ECRECOVER` | 3 | 3 |
| `ERC1271` | 3 | 3 |
| `ERC2612_PERMIT` | 1 | 1 |
| `MODEXP_PRECOMPILE` | 8 | 8 |
| `SIGNATURE_CHECKER` | 2 | 2 |
<!-- untouched-benchmark:end -->

Both sinks missed in the first run are in Circle's `SignatureChecker`. One is a call to Circle's own `ECRecover.recover` library, which the scanner has no rule for. It is still missed. The other was an ERC-1271 call that the scanner reported two lines below the labelled line, so it counted as one miss and as the one false positive. The scanner now reports an encoded call on the line of the low-level call that sends it, which is where the labelling rules put it. The causes, the change and the limits of this split are in `evals/untouched_dataset/README.md`.

```bash
python evals/run_heldout_eval.py --split untouched
```

The website homepage shows the golden, held-out and untouched figures from `website/data/benchmarks.json`. After a change to the scanner, the fixtures or the labels, regenerate it:

```bash
python evals/website_benchmarks.py
```

Optional classification evaluation lives in `evals/run_live_eval.py`. The default command uses a mocked client:

```bash
python evals/run_live_eval.py --estimate
python evals/run_live_eval.py
```

A live run is metered and stays out of default CI. Print the estimate first. The current golden set has 20 sinks: 10 fast-model calls and 10 reasoning-model calls. Using $0.15 / $0.60 per million tokens for `gpt-4o-mini` and $2.50 / $10.00 per million tokens for `gpt-4o`, with about 4 characters per token and 200 output tokens per call, one pass is about $0.032041. Schema retries and citation retries can raise that to 180 calls and about $0.288369. A live call happens only when `--live` is passed and `PQC_LIVE_LLM_EVAL=1` is set with a real `LLM_API_KEY`.

A prompt holds the fixture's source text and its path relative to the repository, such as `evals/golden_dataset/ECDSA.sol`. It does not hold the path of the checkout on your machine, and a live run refuses to send a prompt that names the checkout's directory or your home directory.

```bash
PQC_LIVE_LLM_EVAL=1 python evals/run_live_eval.py --live
```

### Whether a classification is right

The evaluation above checks that an answer fits the schema and quotes the source. `evals/classification_accuracy.py` checks the answer itself, against a hand label for each of the 20 golden findings (`evals/golden_dataset/expected_usage.json`). It runs basic mode and full mode, each with both models answering every finding, so the model can be told from the finding.

```bash
python evals/classification_accuracy.py
```

In the third run, on 22 December 2026, full mode with the router's choice of model named the labelled usage category for 16 of the 20 findings, and for 18 counting a category the label accepts where a stub does not show enough to decide. With `gpt-4o` answering every finding it was 18 of 20, and with `gpt-4o-mini` 16 of 20.

**Migration difficulty.** In the first run the two models gave the same migration difficulty for 6 of the 20 findings in full mode: `gpt-4o-mini` said MEDIUM for 17 and `gpt-4o` said HIGH for 16. The difficulty beside a finding said more about which model the router chose than about the code. Two changes were tried, and a third was made after the runs.

- Giving the model a written definition of the levels and the scanner's answer about the signer (the second run). This was dropped. The usage category as routed fell from 16 of 20 to 6 of 20, and the two models still disagreed about the difficulty.
- Letting the scanner settle the difficulty where its own answer decides it (the third run). This is what the code does. A line where a contract signer is accepted is LOW, a line where only a key holder can sign, the signature is passed on as `v, r, s`, or a contract signer is handed a signature of fixed length is HIGH, and a library line with no caller in its file is UNKNOWN. No model takes part, so the value is the same whichever model was asked.
- Letting the scanner settle a line that checks no signer by the kind of line (27 December 2026, after the runs). P-256 or RSA verification on values passed to it is MEDIUM: the check has to be replaced and its key holders need new keys, and no account has to move. A pairing precompile, and `ecrecover` used to multiply a point, is HIGH: something outside the code changes with it. Modular exponentiation is UNKNOWN, shown as "Depends on the use".

The signer answer settles 7 of the 20 golden findings and 28 of the 45 stored classifications. For the rest the difficulty was a model's estimate, and in the third run the two models gave the same estimate for 4 of those 13 findings. The rule by kind of line settles those as well, so the scanner now settles 20 of the 20 and 45 of the 45, and no published difficulty is a model's estimate. A model's estimate is kept only for a line the scanner could not read a route to in a deployed contract's sources.

The rule by kind gives the first value of the hand label for all 13 golden findings it settles. That agreement shows less than it seems to: the rule was written after the labels by their author, and was changed once to follow them. It reads the kind of line and not the use, so a pairing precompile is HIGH whatever is built on it, and modular exponentiation depends on the use even where the file shows the use.

The set is small and several of its fixtures are stubs. The labels were written by an AI model after it had read one run's answers, and nobody else has checked them. The settling rules are rules the project chose and are not measured against anything independent. The three runs cost $0.3453 for 290 calls. Every answer, the labels and the limits are in [the notes of the measurement](evals/classification/README.md).

### Migration guidance

Full mode writes two or three sentences of migration guidance for each finding. The classification call used to write them. That call is not told what the scanner found, so beside a line the scanner had settled needs no change it told the developer to replace the check. Telling it the scanner's answer made its usage labels much worse (the second run above), so its prompt is left alone and the guidance is written in a call of its own, `src/llm/guidance.py`.

- **What the call is given.** The quoted source, marked as data. What the scanner found, stated as fact: who can sign at the line, whether the code has to change where the scanner settles that, and for a key-only check [what the scanner read about its signer and its signature](#what-a-key-only-check-would-need), with the check rewritten to ask the signer where the scanner wrote one. And the notes for the finding from `src/llm/notes/reference_notes.json`: 27 short notes on the standards involved, each with the pages it was checked against on 23, 26 or 27 December 2026.
- **What is refused.** Guidance that names a standard (an EIP, ERC, RIP or FIPS number) or a signature or proof scheme that the notes it was shown do not name. Guidance that says the opposite of a difficulty the scanner settled. Guidance that writes the scanner's rewritten check with other arguments. Guidance that names a function the line is not in, or calls something a function that is not a function's name. Guidance that speaks of the scanner, uses an internal label or holds a web address: the quoted source is a stranger's text, and it must not be able to talk the model into repeating a link. A refused answer is asked for again, three attempts in all, and a finding with no accepted guidance fails the audit.
- **Which model.** The router's reasoning model (`gpt-4o` by default), whichever model classified the line.
- **Arithmetic.** One more call per finding. On the golden findings it cost $0.0033 a call at $2.50 / $10.00 per million tokens (20 calls for $0.0654), so about $0.07 for 20 findings, and at most three times that if every attempt is used. In the 382 calls made for this work, eight answers were refused and asked for again.

`evals/guidance_quality.py` scores guidance on the 20 golden findings against 46 points written before any call to the step. Guidance from the classification call made 2 of the 46 and contradicted the scanner or itself on 4 findings. Guidance from the step, written by `gpt-4o`, made 40 and contradicted neither on any. That is the run of 30 December 2026, made after the P-256 note had changed twice; the run of 27 December made 42 and the run of 23 December made 41. Of the two points lost, one is on a prompt that had not changed, which is how far two runs of one prompt differ, and one is on a P-256 finding. The measure is a keyword check: it shows that a point is raised, and it cannot tell a true sentence from a false one that uses the same words. The first of six runs passed the measure as first written and was rejected on a hand read, and a hand read of the stored guidance later found a wrong text that no check would have caught. A reading of the newest run's 20 texts found one false statement that no check caught: the text for `P256.sol:95` says that the line calling the P-256 precompile "must be updated to verify a post-quantum scheme", where the note it was shown says that the account contract is what is updated and the verifier is not. The same prompt, sent earlier that day for the published finding, gave a text that does not say it, so which of the two is published was a matter of the sample. It is not fixed. The 10 published P-256 texts all name a scheme, say where it is verified and say that it is the account contract that changes. The first rewrite lost that last statement in 3 of them, and a rewording of the note on 30 December brought it back; one text still leaves out that the key holders need new keys. [evals/guidance/README.md](evals/guidance/README.md) gives every run, what changed between them, and what the measure does not show.

`evals/key_check_guidance.py` scores the guidance of the 9 published findings the scanner read a key-only check for, against 16 points written before the call was told what the scanner read. Before, the guidance made 7 of the 16 and contradicted the scanner on 1 of the 3 findings with a check: it said a function that takes its signature as `bytes` needs a new one that does. After, it makes 11 and contradicts none. The gain is in the checks whose signer is known only from the signature, where the guidance now says that a call has to say who signed. The 5 points still missed are one point five times: where the code names the signer it expects, no text names it.

**The reason shown above the guidance is the classification call's, except where a check finds it false.** It says what the matched line does, and that call is not told which line was matched. Issues #218 and #222 tried to have a later call write it instead, measured three times against a rule fixed beforehand, and the rule was not met, so nothing was switched on. `evals/reason_quality.py` scores reasons on the 20 golden findings against expected answers committed before any call. The classification call's reasons name what the scanner matched for 15 findings and place the line in the right function for 18 and in a wrong one for 1. Reasons from a call of its own (`src/llm/reason.py`) did both for all 20. They failed the check for claiming that a signature is verified on a proof line, on 5 of 6. Read by hand, all five deny it, which the check cannot tell from a claim. The same reading found that the model repeats that denial at the end of half its reasons, which is why this was not waved through. A third run, with that denial refused and the kind of cryptography stated, met every score and failed a reading by hand that its rule also asked for: on the four lines that are function headers, the reason says the line calls what it defines. The step's checks need no model call, and run over the 65 stored reasons they refuse 35: 17 do not name what the scanner matched, 7 place the line in a function that starts below it, 1 says a signature is verified where the scanner found a point multiplication, and 10 more only fail to say what kind of cryptography the line uses. Two of those checks find a statement that is false and not only vague: the wrong function and the signature that is not there. Each of the 8 reasons they refuse was read against its file. 7 are false. 1 is true: `WebAuthn.sol` line 142 is in a function `verify` whose header is above the quoted source, and an overload of the same name starts below the line, so the quoted source alone made a true reason look false. Read with the whole file, the two checks find the 7. For those the site shows the scanner's own note on the line, written with no model, and says so: 6 on the Findings page, and on the Auditor page the same line as one of the 6 (`python -m llm.stored_reasons`, which makes no call). The model's sentence stays in the stored file. The other reasons the checks refuse are not shown to be false, and are shown as they are. [evals/guidance/README.md](evals/guidance/README.md) has all three runs.

### Pilot survey of deployed contracts

A contract account can verify any signature scheme, so its owner can move to a post-quantum scheme without waiting for a protocol change. That only helps where the contracts the account uses ask it for its answer (ERC-1271) and do not recover a secp256k1 key. The pilot asks how often that holds for contracts in heavy use. It is a small sample, run five times. The first run found two defects in the scanner, the second found a limit and the third a missing pattern, and each was fixed before the next run. After the fourth, a comparison with another project's labels (`evals/curated/`) found a verdict given for contracts whose code had not been read, which was fixed before the fifth. The verdicts below are from the fifth run. The checks by reading were made on the second run and are reported as they were found then, with what the fifth run gives for the same labels beside them.

**Selection.** The rule was fixed in issue #147 before anything was scanned: the 50 addresses with code that were sent the most transactions in 500 blocks of Ethereum mainnet, every 100th block ending at block 26,616,000 (about seven days). A contract creation is not counted, and neither is a call made inside a transaction. An account that delegates to a contract under EIP-7702 is passed over. Nothing was added or removed afterwards, so a contract that is not verified stays on the list. `evals/survey/selection.json` holds the list. The rule favours contracts that are called directly, such as tokens, routers, bridges and bots. Contracts reached through other contracts, such as pools, shared libraries and account implementations, are under-represented.

**Results.** Each address was fetched from Sourcify and scanned, a proxy's implementations included (`evals/survey/results.json`, the fifth run). 43 were scanned, 6 are not verified on Sourcify, and 1 has verified source the scanner cannot use. The scan found 179 sinks, 175 of them on a line that checks a signer. 84 of the 175 are in code the deployed contract never reaches: library functions that are compiled in and never called.

| Verdict | Addresses | Meaning |
| :--- | ---: | :--- |
| `KEY_ONLY_PATH` | 5 | At least one check, reached from the contract's own functions, that only a key holder can satisfy. |
| `CONTRACT_SIGNERS_ACCEPTED` | 12 | Signature checks are reached, and every one accepts a contract signer. |
| `NO_SIGNATURE_CHECK` | 15 | No check of an account's signature is reached. |
| `UNDETERMINED` | 11 | An answer the scanner could not settle, such as a signature passed on to a token's `permit`, or code the address runs that was not scanned: an implementation that could not be scanned, or code that a fallback function hands calls to. |
| `NOT_SCANNED` | 7 | Not verified, or not usable. |

Three things to keep in mind when reading the table. `KEY_ONLY_PATH` covers two situations, which `key_only_scope` in `deployed.survey` tells apart from the same answers. In 2 of the 5 addresses every signature check the contract reaches is key-only (`EVERY_CHECK`): the Bot at rank 6 and CompressedOracleV1. In the other 3 a key-only check stands beside one that a contract signer can pass (`SOME_CHECKS`): UniversalRouter at rank 7, PrioUpdateRegistry and the 1inch router. The scanner does not say whether the two checks are for the same party. In the 1inch router they are: `fillOrder` recovers the maker's key, and a separate entry point, `fillContractOrder`, serves a maker that is a contract. In PrioUpdateRegistry they are not: the key is recovered for one party and the contract is asked for another. Neither group says that a contract account is shut out. CompressedOracleV1 has a separate function for pushers that are contracts, which checks no signature, and the scanner does not look for such a route. `UNDETERMINED` includes the three ERC-4337 EntryPoint contracts on the list. An EntryPoint asks each account to approve its own operation, which a contract signer passes, and it also hands signatures to an aggregator that the account names, which the scanner cannot settle. It also includes two contracts whose fallback function hands calls to code that was not read, OwnedProxy and the Bot at rank 37: Sourcify names no implementation for either, so what was scanned says nothing about the checks they run. And six verdicts do not agree with a reading of the contract: they are listed under **Check of verdicts** below.

**Check by reading.** This check was made on the second run (`evals/survey/second_run/results.json`). 25 of the 141 lines the first run had not labelled were drawn with a fixed seed (154) and answered by reading each contract's verified source, with calls resolved by hand. The labels were committed before the scanner's answer for any of those lines was looked at (`evals/survey/hand_labels.json`, which also records what had been seen by then). The scanner agreed with 24 of the 25. The one it got wrong:

| Cause | Line |
| :--- | :--- |
| The function also asks a contract through ERC-1271, but for another party (1) | PrioUpdateRegistry `PrioUpdateRegistry.sol:256` |

With 25 lines the figure is rough: an exact 95% interval for 24 of 25 runs from 80% to nearly 100%. The check is of single lines, and one wrong line can change a verdict, as that one did. Whole verdicts are checked under **Check of verdicts** below.

The miss was a limit of the scanner, fixed in #158 before the third run. The third, the fourth and the fifth run agree with 25 of the same 25. That is not a measurement, because the fix was written against that line. 24 of 25 stays the figure for lines the scanner had not been changed for. The 9 lines the fourth run added were found after the sample was drawn, so no sampled line covers them.

A second reader labelled the same 25 lines from the question and the sources alone, without the scanner, its answers or the first labels, and gave the same answer for 25 of the 25 lines. Both readers are AI models: the first is the assistant that helped write the scanner and its fix, the second a separate session of it. The labels, the definition and the scanner come from the same author. Nobody independent has checked them.

**Check of verdicts.** Every verdict was then set against a reading of the whole contract (#157). Two readers answered one question for each of the 43 scanned addresses, from its verified source: can a call to the contract run a check of an account's signature, and who can that account be? The question and its rules were fixed before any contract was read, and the labels were committed before they were compared with the verdicts (`evals/survey/verdict_labels.json`, which holds the question, both answers and the lines each label rests on). A reader can also answer that the contract only passes the signature to another contract, or that a proxy's implementation has no source. Both count as agreeing with `UNDETERMINED`.

The labels were first compared with the second run. Its verdict agreed with the reading for 33 of the 43 addresses, and for 28 of the 37 where the scanner gave a verdict other than `UNDETERMINED`. One of the ten differences was PrioUpdateRegistry, which that run put under `CONTRACT_SIGNERS_ACCEPTED`: a key recovery for one party beside an ERC-1271 check for another, the limit fixed in #158. The third run put it under `KEY_ONLY_PATH`, as the readers did. Three more were the ERC-4337 EntryPoints at ranks 4, 17 and 26, where the scanner reported no signature check because it had no pattern for the calls an EntryPoint makes. The pattern was added in #165 before the fourth run, which puts them under `UNDETERMINED`: the readers answered that an EntryPoint passes signatures on to an aggregator, and that answer counts as agreeing. A fifth was OwnedProxy, a proxy that keeps its implementation in a storage slot of its own. The scanner did not see that it was a proxy and reported no signature check. Since #173 it sees a fallback function that hands calls to other code, and the fifth run puts OwnedProxy under `UNDETERMINED`, which agrees with the readers' answer that its implementation has no source. None of these gains is a measurement, because each fix was made with the readers' answers known.

In the fifth run the verdict agrees with the reading for 37 of the 43 addresses, as in the fourth: OwnedProxy now agrees and the Bot at rank 37 no longer does. Of the 32 where the scanner gave a verdict other than `UNDETERMINED`, 28 agree. The 6 that differ:

| Cause | Addresses |
| :--- | :--- |
| A plugin asked in place of the owner. The scanner reads it as an ERC-1271 check, the readers as a signature passed to another contract (2) | SingleOwnerMSCA at ranks 25 and 30 |
| The signer picks a key or a contract with a flag. The scanner reports both as accepted, and the readers' rule 3 counts the key branch as a key-only path (2) | GPv2Settlement, Angstrom |
| A `permit` passed on as raw calldata is not seen (1) | UniversalRouter at rank 3 |
| The fallback function hands calls to extension contracts whose source was not read. The scanner says it cannot tell. The readers answered `NO_SIGNATURE_CHECK` from the source in hand, at medium confidence, and noted that the extension code could not be read (1) | Bot at rank 37 |

The readers agreed with each other on 41 of the 43. The two they differ on are GPv2Settlement and Angstrom, and both were settled by rule 3 as written, which is also how both readers labelled the 1inch router. In all three the same party can take a route that asks its contract, so `KEY_ONLY_PATH` there means that a key-only path exists, not that a contract account is shut out.

What this check cannot show: all 43 addresses were read, so each figure is exact for this list and says nothing about other contracts. The readers are AI models, in sessions that were given the question and the sources and not the scanner, its answers or this repository. The reader who settled the two differences had seen the scanner's verdicts. The question, the rules and the scanner come from the same author, and nobody independent has checked the labels. Several labels rest on a judgement both readers made the same way and marked as uncertain: counting an EntryPoint's aggregator call and an account's plugin call as a signature passed on, and counting the recovery in the newer UniversalRouter's `executeSigned` as a key-only check.

**Earlier runs.** The first run (`evals/survey/first_run/`) counted `KEY_ONLY_PATH` 4, `CONTRACT_SIGNERS_ACCEPTED` 11, `NO_SIGNATURE_CHECK` 18, `UNDETERMINED` 10 and `NOT_SCANNED` 7. Its 25 lines were drawn from all 166 with a fixed seed (147), and the scanner agreed with 16 of the 25. The nine it got wrong:

| Cause | Lines |
| :--- | :--- |
| The deployed contract never reaches the line, and the scanner answered without asking that first (4) | RelayDepository `SafeTransferLib.sol:516` and `SignatureCheckerLib.sol:415`, PrioUpdateRegistry `SignatureCheckerLib.sol:56`, RelayApprovalProxy `SignatureCheckerLib.sol:321` |
| The contract calls one overload, and the line is in another function of the same name (3) | RelayDepository `SignatureCheckerLib.sol:198`, AggregationRouterV6 `AggregationRouterV6.mainnet.sol:1038` and `AggregationRouterV6.mainnet.sol:1137` |
| The function also recovers a key, but for another party (2) | PrioUpdateRegistry `SignatureCheckerLib.sol:250`, SingleOwnerMSCA `SingleOwnerMSCA.sol:125` |

The first two causes were defects, fixed in #152 before the second run: reach is now asked before any other answer, and a call is matched by its number of arguments. With the fix the second run agreed with 23 of the same 25. That is not a measurement, because the fix was written against those lines, which is why the second run drew lines the first had not labelled. The fix moved four verdicts, all out of `UNDETERMINED`: RelayDepository and the Across SpokePool to `CONTRACT_SIGNERS_ACCEPTED`, MetaBridge and RelayRouter to `NO_SIGNATURE_CHECK`. Each had been held there by a forwarded `permit` in library code it never calls.

The second run (`evals/survey/second_run/`) counted `KEY_ONLY_PATH` 4, `CONTRACT_SIGNERS_ACCEPTED` 13, `NO_SIGNATURE_CHECK` 20, `UNDETERMINED` 6 and `NOT_SCANNED` 7. The third cause above was still open in it, and its own check found the same limit on another line. It was fixed in #158 before the third run: two checks whose lines name different signers are now told apart. The first three runs read the same sources and found the same 170 sinks. Between the second and the third, the answers of 6 lines changed, in PrioUpdateRegistry and SingleOwnerMSCA, and one verdict moved: PrioUpdateRegistry, from `CONTRACT_SIGNERS_ACCEPTED` to `KEY_ONLY_PATH`.

The third run (`evals/survey/third_run/`) counted `KEY_ONLY_PATH` 5, `CONTRACT_SIGNERS_ACCEPTED` 12, `NO_SIGNATURE_CHECK` 20, `UNDETERMINED` 6 and `NOT_SCANNED` 7. The scanner then had no pattern for an ERC-4337 EntryPoint, added in #165 before the fourth run. The fourth run read the same sources again. It found the same 170 sinks with the same answers and 9 more, three in each EntryPoint: the call to the account, the call to the paymaster and the call to the aggregator. Three verdicts moved, all from `NO_SIGNATURE_CHECK` to `UNDETERMINED`. The fourth run agrees with 25 of the first run's 25 lines, which again is not a measurement.

The fourth run (`evals/survey/fourth_run/`) counted `KEY_ONLY_PATH` 5, `CONTRACT_SIGNERS_ACCEPTED` 12, `NO_SIGNATURE_CHECK` 17, `UNDETERMINED` 9 and `NOT_SCANNED` 7. It reported no signature check for two contracts whose fallback function hands calls to code that was not scanned, because Sourcify names no implementation for either. The scanner has looked for such a fallback function since #173. The fifth run read the same sources again and found the same 179 sinks with the same answers. Two verdicts moved, both from `NO_SIGNATURE_CHECK` to `UNDETERMINED`: OwnedProxy and the Bot at rank 37. The fifth run agrees with 25 of the first run's 25 lines, which again is not a measurement.

**Tracking.** A workflow reads the same 50 addresses again on the first day of each month (`.github/workflows/survey-tracking.yml`) and compares what it finds with the stored run (`evals/survey_track.py`). The comparison tells two causes apart. Either what is published for an address changed: it gained or lost verified source, a proxy names another implementation, or a contract's sources have another digest. Or the sources are the same and the scanner answers differently, which means the scanner has changed since the stored run. The report goes to the run's summary, and the workflow opens an issue when what is published changed or a verdict did. It makes no model call and changes nothing in the repository: the stored run and the figures above move only when someone runs the survey again and commits it.

The first read, on 22 December 2026 (`evals/survey/tracking/2026-12-22.json`), found no change at any of the 50 addresses since the fifth run. The two runs still differ in 11 of their records, because the scanner has since begun to read which check comes first and has reworded its notes. The comparison leaves a note out, and an order that one of the runs did not read, which is why it is not a plain comparison of files.

The list is fixed, so the tracker says nothing about contracts that have come into heavy use since it was drawn. Deployed code changes rarely, so most months will report nothing. GitHub stops a scheduled workflow in a public repository that has had no activity for 60 days, and it then has to be switched on again by hand.

```bash
python -m deployed.survey --selection evals/survey/selection.json --out new.json
python evals/survey_track.py --after new.json
```

**Related work.** DefiLlama's [quantum readiness pages](https://defillama.com/quantum-readiness) rate chains. [PQBeat](https://github.com/ZKNoxHQ/PQbeat) assigns stages to chains, wallets and a hand-picked list of protocols, with ERC-1271 support as one criterion for a protocol. Neither reads deployed source for each signature check, publishes its selection rule, or states an error rate.

To rebuild the list and the results, and to compare them with the labels (the first two commands use the network, and none makes a model call):

```bash
python -m deployed.selection --rpc-url https://<an Ethereum JSON-RPC endpoint> --last-block 26616000 --code-block <a recent block> --out selection.json
python -m deployed.survey --selection evals/survey/selection.json --out results.json
python evals/survey_check.py
python evals/verdict_check.py
```

The third command prints the agreement of each run with the sample labelled for it, and of each later run with the earlier samples. The fourth prints how the verdicts of the second run and of the current run compare with the reading of each contract.

The site's [Survey page](https://skwaters.github.io/solidity-pqc-auditor/survey.html) shows these figures and one row for each address. It reads `website/data/survey.json`, which holds only what the page shows and is built from the committed results and labels. A test fails when the two are out of step. To rebuild it:

```bash
python evals/website_survey.py
```

### Compared with labels from another project

The [`ethereum/pq-chain-analysis`](https://github.com/ethereum/pq-chain-analysis) project classified 433 mainnet contracts by hand, and one of its labels says how each checks an ECDSA signature. Nobody who wrote those labels had seen this scanner. `evals/curated_check.py` splits their list in two with a seed, scans the open half from Sourcify and sets each verdict beside its label, by a rule fixed before any of those addresses was scanned. The open half was read and used to fix the scanner. The held half was then scanned once, on 22 December 2026, with nothing about its addresses seen: the verdict agrees with their label at 132 of the 133 addresses where the scanner gave a settled verdict, and 79 of its 212 addresses gave no comparison. The method, every scan and every difference are in [the notes of the comparison](evals/curated/README.md).

The site's [Comparison page](https://skwaters.github.io/solidity-pqc-auditor/comparison.html) shows the figures and one row for each address of the two halves. It reads `website/data/comparison.json`, which is built from the committed scans. A test fails when the two are out of step. To rebuild it:

```bash
python evals/website_comparison.py
```

### Stored classifications

The stored findings index is built by the scanner alone and is reproducible. What a model says about a finding is not, so it is kept in its own file, `website/data/classified_findings.json`, and the Findings page shows it beside each finding. Each classification names its finding by id and holds a SHA-256 of the source text the finding quotes. When the scanner or a source changes that text, the classification is out of date:

```bash
python -m llm.corpus_classifier --prune
```

removes the out-of-date ones without a new run. The tests fail until that is done.

The command prints an estimate and makes no call:

```bash
python -m llm.corpus_classifier
```

A run is metered. It needs both switches and stops at a budget:

```bash
PQC_LIVE_LLM_CLASSIFY=1 python -m llm.corpus_classifier --live --budget-usd 2.00
```

- **Budget.** The default is 2.00 US dollars and the most a run accepts is 5.00. Before each call the worst cost of that call is reserved: every byte of the prompt counted as an input token, and the full output cap of 400 tokens. A call that could pass the budget is not made. A model with no recorded price is refused.
- **Arithmetic.** At $0.15 / $0.60 per million tokens for `gpt-4o-mini` and $2.50 / $10.00 for `gpt-4o`, one call for each of the 45 stored findings is about $0.10. With every retry used (25 calls a finding) the ceiling is about $4.70, which is why the budget is enforced in code.
- **What is sent.** Repository-relative paths and the public source text around each finding. A path of the local machine in a prompt stops the run.
- **What is stored.** The usage category, the migration difficulty, a reason and guidance as one plain line each, and the model that gave them. For the guidance: the model that wrote it, the SHA-256 of the prompt it was written from, and the ids of the notes it was shown. `difficulty_by` says whether the scanner settled the difficulty or the model estimated it, and for a settled one `difficulty_reason` holds the scanner's sentence. The file also records the calls, tokens and cost of every run that wrote it.
- **Settling.** `python -m llm.corpus_classifier --settle` applies the scanner's two rules to the stored file again, after a rule or the scanner changes. It makes no call.
- **Resuming.** The file is written after every finding. A later run classifies only the findings that have no current classification; `--all` starts again.
- **Guidance.** A classification run stores what the classification call wrote. `python -m llm.stored_guidance` then writes the guidance with the guidance step, for this file and for the Auditor page's samples, and leaves the labels alone. It prints an estimate and makes no call; `PQC_LIVE_LLM_GUIDANCE=1 python -m llm.stored_guidance --live --budget-usd 0.50` runs it. Stored guidance is out of date when the prompt it was written from has changed (the source, the scanner's answer, the usage label or a note) or when its text no longer passes the step's checks. Only out-of-date guidance is written, and a test fails while any is out of date. Writing it for the 52 stored findings cost $0.2617 in 77 calls: 68 on 23 December 2026, 16 of them to rewrite texts after a hand read, and 9 on 26 December to rewrite the guidance of key-only checks from what the scanner read about them. Rewriting 7 of those texts after four notes changed cost $0.0471 in 12 more calls on 27 December ([what the change was and what it did](evals/guidance/README.md#four-notes-corrected-the-earlier-erc-1271-form-and-erc-7597)), and giving two texts the check the scanner rewrote cost $0.0157 in 4. Rewriting 21 texts after the scanner began to settle the difficulty of a line that checks no signer cost $0.0669 in 22 ([what the texts gained and did not](evals/guidance/README.md#a-line-that-checks-no-signer-the-difficulty-settled-by-a-rule)). Rewriting the 10 P-256 texts after their note was given the schemes to move to cost $0.0489 in 13 ([what the texts gained and lost](evals/guidance/README.md#the-p-256-note-names-the-schemes-to-move-to)), and rewriting them again on 30 December, after that note was reworded, cost $0.0376 in 10 ([what they won back](evals/guidance/README.md#one-sentence-of-the-p-256-note-says-who-changes-and-to-which-scheme)).

The usage category, the reason and the guidance are a model's writing and can be wrong. The line number and the quoted source always come from the scanner, and so does the migration difficulty where `difficulty_by` is `SCANNER`.

## Documentation & Decisions

* **[ADR-001](ADR-001-deterministic-slicing-before-llm-classification.md):** Architectural rationale for deterministic context slicing prior to LLM classification.
* **[Learning Notes](docs/adr/learning-notes.md):** Reference notes on EVM precompiles, elliptic curve pairings, and Ethereum PQC primitives.

## Releases

Intentional releases use git tags. Install a tagged revision with:

```bash
git checkout v0.4.0
pip install -e ".[dev]"
```

Publish the GitHub Release for an existing tag without moving it:

```bash
gh release create v0.4.0 --title "v0.4.0" --notes-file docs/releases/v0.4.0.md --verify-tag
```

See `CHANGELOG.md` and `docs/releases/` for release notes. The `v0.4.0` notes record three sets of results. The golden results are 100% sink recall, 0% control false positives, and 100% citation line-number accuracy. The held-out benchmark has 92% sink recall and 99% sink precision. The untouched split had 91% sink recall and 95% sink precision in its first run, and has 96% sink recall and 100% sink precision now. One scanner rule was changed with the first-run result known, so the figures now are not a first-run measurement. Earlier notes are in `docs/releases/v0.3.0.md`, `docs/releases/v0.2.0.md` and `docs/releases/v0.1.0.md`.

## Contributing

Contributions are welcome. Please open an issue to discuss major changes before submitting a Pull Request, and ensure all new scanner rules include `pytest` unit tests.

## License

This project is licensed under the MIT License. The licence in `LICENSE` covers the code, tests and documents written for it.

The repository also holds unmodified copies of Solidity files from other projects, kept as inputs for the scanner. Each one stays under its own licence, which its header names. Most are MIT, some are Apache-2.0 or BSD-3-Clause, and `Safe.sol` is LGPL-3.0. [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) lists every copied file with its upstream repository, pinned commit and licence, and `third_party/licenses/` holds the licence texts.

The website serves two font files, Figtree and JetBrains Mono, from `website/fonts/`, so a page asks no other site for anything. They are under the SIL Open Font License 1.1. The licence text of each is served beside it, and the notices record where each file came from.

After adding or removing a copied file, put the upstream's licence files at the pinned commit under `third_party/licenses/`, record them in `third_party/licenses.json`, and regenerate the notices:

```bash
python -m pipeline.third_party_notices
```
