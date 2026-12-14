# Held-out benchmark

This directory measures the scanner on Solidity sources that its rules were not written against. Each sink is labelled by hand, and the scanner is scored per sink, not per file.

Run it with:

```bash
python evals/run_heldout_eval.py
```

## Contents

- `sources/` holds upstream files, unmodified, under `<repository>/<commit>/`. Every file keeps its own licence header. Each licence is permissive: MIT, BSD-3-Clause or Apache-2.0.
- `manifest.json` records, for each file, the upstream repository, ref, commit, path, licence and SHA-256, its role, and its labelled sinks.
- A source that needs a constant from another file also lists its `imports`: the files it imports with a relative path, directly or through another import, from the same repository and commit. Such a source and its imports are stored under `<repository>/<commit>/tree/` at their upstream paths, so the relative imports resolve as they do upstream. An imported file is there only so the scanner can read its constants. It has no labels, the scanner is not run on it, and nothing in it is scored.

A source has one of three roles:

| Role | Meaning |
| :--- | :--- |
| `library` | Implements signature or curve verification |
| `consumer` | Calls a verification library or another contract |
| `control` | Makes low-level calls but has no sink; any finding is a false positive |

## Labelling rules

A sink is a line where the contract asks for a public-key signature or curve operation to be checked or computed. Labels are made by reading the source. They do not depend on what the scanner reports.

Each label is a line number, a kind, and a short piece of text that must appear on that line.

| Kind | Label this |
| :--- | :--- |
| `ECRECOVER` | A call to the `ecrecover` builtin, or a low-level call to precompile `0x01` |
| `MODEXP_PRECOMPILE` | A low-level call to precompile `0x05` |
| `BN254_PRECOMPILE` | A low-level call to precompile `0x06`, `0x07` or `0x08` |
| `BLS12_PRECOMPILE` | A low-level call to a precompile from `0x0b` to `0x11` |
| `P256` | A low-level call to precompile `0x100` or to a deployed P-256 verifier contract, or a call to a P-256 verification function such as `P256.verify`, `WebAuthn.verify` or `FCL_ecdsa.ecdsa_verify` |
| `ECDSA` | A call to an ECDSA library recovery function such as `recover` or `tryRecover`, written as `ECDSA.recover(...)` or attached as `hash.recover(...)` |
| `SIGNATURE_CHECKER` | A call to a library function that checks a signature for an account or a contract signer, such as `isValidSignatureNow` from OpenZeppelin `SignatureChecker` or Solady `SignatureCheckerLib`, or `verify` from Permit2 `SignatureVerification` |
| `RSA` | A call to an RSA verification function |
| `ERC1271` | An external call that asks another contract to validate a signature: `isValidSignature` in Solidity or assembly, or a call to an ERC-6492 verifier |
| `ERC2612_PERMIT` | An external ERC-20 permit call that passes `v`, `r` and `s`, in Solidity or assembly: ERC-2612 `permit(owner, spender, value, deadline, v, r, s)` or the DAI-style `permit(holder, spender, nonce, expiry, allowed, v, r, s)` |
| `ERC721_PERMIT` | An external ERC-721 permit call, which approves a spender for one token ID. The signature is passed as `v`, `r` and `s` (Uniswap v3 positions) or as `bytes` (ERC-4494, Uniswap v4 positions) |
| `PERMIT2` | An external call to a Permit2 function that takes a signature, in Solidity or assembly: `permit`, `permitTransferFrom` or `permitWitnessTransferFrom` |

Further rules:

- A precompile call is labelled however the address is written: hex, decimal, `address(N)`, or a constant. This includes a constant that another file defines.
- The label goes on the line that holds the call keyword or the function name. For a call that spans lines, that is the line with `staticcall(`, `call(`, or `.tryRecover(`.
- Declarations are not sinks. A constant that holds a precompile address, a `using` directive, an import, and a function definition are not labelled.
- References that do not verify anything are not sinks. Types, errors, selectors and hashing helpers such as `ECDSA.RecoverError` or `toEthSignedMessageHash` are not labelled.
- Calls to other precompiles, such as SHA-256 at `0x02` or identity at `0x04`, are not sinks.
- A call to a function that the same file defines is not a sink. The sink is the call inside that function.

Permit calls for other token standards, such as an ERC-1155 operator permit, have no kind and are not labelled. A finding on such a line counts as a false positive.

## Scoring

A scanner finding is a true positive when its file, line and kind match a label. A finding with no matching label is a false positive. A label with no matching finding is a false negative. Several scanner patterns of one kind on one line count once.

## Permit calls and the false positive

Permit calls are told apart by function name and argument count, because the scanner does not know the type of the receiver. A `permit` call with seven or eight arguments is reported as `ERC2612_PERMIT`, and one with six arguments as `ERC721_PERMIT`. A `permit` call with three arguments is reported as `PERMIT2` only when the receiver's name says so, such as `permit2`, `IAllowanceTransfer` or `ISignatureTransfer`. `permitTransferFrom` with four arguments and `permitWitnessTransferFrom` with six are reported as `PERMIT2` on any receiver. In assembly, a call is reported when one of the ten selectors in `src/scanner/signature_functions.py` is stored where the call's input starts.

The scanner reports one false positive. Solbase `SelfPermit` calls an ERC-1155 operator permit with seven arguments, and the scanner reports it as `ERC2612_PERMIT`. It is a signature check, but it is not an ERC-20 permit and has no kind here.

## Constants from imported files

A precompile address or a function selector is often a named constant that another file defines. The scanner follows the relative imports of the file it scans, and uses the constants those files declare when the scanned file does not declare the name itself. Findings are still reported only in the scanned file. That rule is in `src/scanner/imports.py`.

The rule has these limits:

- Only imports whose path starts with `./` or `../` are followed. An import through a remapping or a package name, such as `@openzeppelin/...` or `solady/...`, is not resolved, because the scanner does not know where a project keeps those files.
- A namespace import, `import * as C from "./C.sol"` or `import "./C.sol" as C`, is not resolved.
- A named import, `import {A} from "./C.sol"`, brings in only the listed names. A plain import brings in every constant, including those the imported file imports in turn.
- The scanner follows imports to a depth of 8 and reads at most 64 imported files for one scanned file. It reads only `.sol` files of up to 1 MB.
- A constant counts only when it has a literal value. A value that another expression computes is not resolved.

With the imported files in place, the scanner reports all 11 sinks in this set that depend on an imported constant: Randamu `BLS2` (3 modexp, 3 BLS12-381), Seaport `SignatureVerification` (1 ecrecover, 1 ERC-1271 in assembly), get-smooth `SCL_modular` (2 modexp) and get-smooth `ECDSA256r1` (1 modexp). Without them it reports none of the 11.

## Known misses

The scanner does not report 10 of the 123 labelled sinks.

| Cause | Kind | Missed | Where |
| :--- | :--- | :--- | :--- |
| Call to an ERC-6492 verifier contract | `ERC1271` | 4 | Solady `SignatureCheckerLib` (2, in assembly), Coinbase `SpendPermissionManager` (2) |
| Call to a verification function the scanner has no rule for | `SIGNATURE_CHECKER`, `P256` | 3 | Permit2 `SignatureVerification.verify` attached with `using` in Uniswap v4 `ERC721Permit_v4` (2), ENS `P256Precompile.verify` (1) |
| Low-level call to a P-256 verifier contract at a fixed address | `P256` | 1 | Daimo `P256` |
| ERC-721 permit that passes the signature as `bytes` | `ERC721_PERMIT` | 2 | Solbase `SelfPermit` (1, ERC-4494 with four arguments), Kyber `PermitHelper` (1, Uniswap v4 positions with five arguments) |

ERC-1271 calls are reported when they are written in Solidity, as a member call or through `abi.encodeCall`, `abi.encodeWithSelector` or `abi.encodeWithSignature`. They are also reported when they are written in assembly and the `isValidSignature` selector is stored with `mstore` at the place where the call's input starts. That rule is in `src/scanner/assembly_selector_calls.py`.

ERC-721 permits that pass the signature as `bytes` are not reported. They take four or five arguments, and so do unrelated functions named `permit`, so the argument count alone does not identify them.

Calls to an ERC-6492 verifier are not reported. The standard fixes no verifier address and no function name, so a rule would have to name one deployment or one project's function.

No rule has been added for a specific line or file here, because a rule shaped to one benchmark file would make the benchmark meaningless.

## Limits

- The set is small: 48 files from 37 repositories. Treat the numbers as a measurement on these files, not as an estimate for all Solidity code.
- The files are not a random sample. They were picked by hand from well-known projects, so common libraries are over-represented.
- The largest file, Solady `SignatureCheckerLib`, holds 18 of the 123 labels.
- The 27 files added in the second round were chosen and labelled before the scanner was run on them. No file was dropped after its result was known.
- The assembly ERC-1271 rule was written with Solady `SignatureCheckerLib` already in the set, so its 10 calls there are not an independent test of that rule. 1inch `ECDSA` was added and labelled before the rule was written, as an independent check. The rule reports all 4 of its assembly ERC-1271 calls.
- The 5 files with DAI-style, ERC-721 and Permit2 permits were chosen and labelled before the rules for those shapes were written. The rules follow the published function signatures, but the author had read the files first, so this is a weaker check than files the author had never seen.
- The imported-constant rule was written with Randamu `BLS2` and Seaport `SignatureVerification` already in the set as known misses, so their 8 sinks are not an independent test of that rule. get-smooth `SCL_modular` and `ECDSA256r1` were chosen and labelled before the rule was written, as an independent check. The rule reports all 3 of their sinks. Both files come from one organisation and the author had read them before writing the rule, so this is a small check and a weaker one than files the author had never seen.
- Two sink kinds have no label here: `ERC4337_VALIDATION` and `ERC4337_AGGREGATOR`. The calls are made by an ERC-4337 EntryPoint, whose reference implementation is under GPL-3.0, and this set holds only permissively licensed files. The rules for them are checked by unit tests and not by this benchmark.
- The labels and the scanner rules have the same author. The labels follow the written rules above, but they have not been reviewed independently.
- A stricter check is kept apart from this set. `evals/untouched_dataset/` holds files that were chosen and labelled before the scanner was first run on them, and its figures are reported separately.
- Scanner rules must not be written for a specific file in this directory. Changes should target a general pattern, with their own unit tests.

## Adding a source

1. Pick an upstream file with a permissive licence in its SPDX header, and a commit. Decide to include it before running the scanner on it.
2. Copy the file, unmodified, to `sources/<repository>/<commit>/`.
3. Add an entry to `manifest.json` with the pin, the SHA-256 and the labels.
4. If a labelled sink uses a constant from a file that the source imports with a relative path, store the source at `sources/<repository>/<commit>/tree/<upstream path>`, copy each imported file to its own upstream path under the same `tree/` directory, and list each one under `imports` with its licence and SHA-256.
5. Run `python evals/run_heldout_eval.py --update-readme` to update the README numbers.
6. Run `python evals/website_benchmarks.py` to update the figures the website homepage shows.
7. Copy the upstream's licence files at the pinned commit to `third_party/licenses/<owner>__<repository>/<commit>/`, record them in `third_party/licenses.json`, and run `python -m pipeline.third_party_notices`.
8. Run `pytest`.
