# Held-out benchmark

This directory measures the scanner on Solidity sources that its rules were not written against. Each sink is labelled by hand, and the scanner is scored per sink, not per file.

Run it with:

```bash
python evals/run_heldout_eval.py
```

## Contents

- `sources/` holds upstream files, unmodified, under `<repository>/<commit>/`. Every file keeps its own licence header. Each licence is permissive: MIT, BSD-3-Clause or Apache-2.0.
- `manifest.json` records, for each file, the upstream repository, ref, commit, path, licence and SHA-256, its role, and its labelled sinks.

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
| `ERC2612_PERMIT` | An external `permit(owner, spender, value, deadline, v, r, s)` call |

Further rules:

- A precompile call is labelled however the address is written: hex, decimal, `address(N)`, or a constant. This includes a constant that another file defines.
- The label goes on the line that holds the call keyword or the function name. For a call that spans lines, that is the line with `staticcall(`, `call(`, or `.tryRecover(`.
- Declarations are not sinks. A constant that holds a precompile address, a `using` directive, an import, and a function definition are not labelled.
- References that do not verify anything are not sinks. Types, errors, selectors and hashing helpers such as `ECDSA.RecoverError` or `toEthSignedMessageHash` are not labelled.
- Calls to other precompiles, such as SHA-256 at `0x02` or identity at `0x04`, are not sinks.
- A call to a function that the same file defines is not a sink. The sink is the call inside that function.

The rules do not yet cover Permit2 `permit` calls, DAI-style permits or ERC-721 permits. Files whose only sinks have these shapes are left out until the rules are extended.

## Scoring

A scanner finding is a true positive when its file, line and kind match a label. A finding with no matching label is a false positive. A label with no matching finding is a false negative. Several scanner patterns of one kind on one line count once.

## Known misses

The scanner does not report 16 of the 106 labelled sinks.

| Cause | Kind | Missed | Where |
| :--- | :--- | :--- | :--- |
| Call whose precompile address or ERC-1271 selector is a constant that another file defines | `MODEXP_PRECOMPILE`, `BLS12_PRECOMPILE`, `ECRECOVER`, `ERC1271` | 8 | Randamu `BLS2` (3 modexp, 3 BLS12-381), Seaport `SignatureVerification` (1 ecrecover, 1 ERC-1271 in assembly) |
| Call to an ERC-6492 verifier contract | `ERC1271` | 4 | Solady `SignatureCheckerLib` (2, in assembly), Coinbase `SpendPermissionManager` (2) |
| Call to a verification function the scanner has no rule for | `SIGNATURE_CHECKER`, `P256` | 3 | Permit2 `SignatureVerification.verify` attached with `using` in Uniswap v4 `ERC721Permit_v4` (2), ENS `P256Precompile.verify` (1) |
| Low-level call to a P-256 verifier contract at a fixed address | `P256` | 1 | Daimo `P256` |

The scanner reads one file at a time, so it cannot resolve a constant that another file defines.

ERC-1271 calls are reported when they are written in Solidity, as a member call or through `abi.encodeCall` or `abi.encodeWithSelector`. They are also reported when they are written in assembly and the `isValidSignature` selector is stored with `mstore` at the place where the call's input starts. That rule is in `src/scanner/assembly_selector_calls.py`.

Calls to an ERC-6492 verifier are not reported. The standard fixes no verifier address and no function name, so a rule would have to name one deployment or one project's function.

No rule has been added for a specific line or file here, because a rule shaped to one benchmark file would make the benchmark meaningless.

## Limits

- The set is small: 41 files from 31 repositories. Treat the numbers as a measurement on these files, not as an estimate for all Solidity code.
- The files are not a random sample. They were picked by hand from well-known projects, so common libraries are over-represented.
- The largest file, Solady `SignatureCheckerLib`, holds 18 of the 106 labels.
- The 27 files added in the second round were chosen and labelled before the scanner was run on them. No file was dropped after its result was known.
- The assembly ERC-1271 rule was written with Solady `SignatureCheckerLib` already in the set, so its 10 calls there are not an independent test of that rule. 1inch `ECDSA` was added and labelled before the rule was written, as an independent check. The rule reports all 4 of its assembly ERC-1271 calls.
- The labels and the scanner rules have the same author. The labels follow the written rules above, but they have not been reviewed independently.
- Scanner rules must not be written for a specific file in this directory. Changes should target a general pattern, with their own unit tests.

## Adding a source

1. Pick an upstream file with a permissive licence in its SPDX header, and a commit. Decide to include it before running the scanner on it.
2. Copy the file, unmodified, to `sources/<repository>/<commit>/`.
3. Add an entry to `manifest.json` with the pin, the SHA-256 and the labels.
4. Run `python evals/run_heldout_eval.py --update-readme` to update the README numbers.
5. Run `python evals/website_benchmarks.py` to update the figures the website homepage shows.
6. Run `pytest`.
