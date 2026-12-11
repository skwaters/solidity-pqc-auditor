# Held-out benchmark

This directory measures the scanner on Solidity sources that its rules were not written against. Each sink is labelled by hand, and the scanner is scored per sink, not per file.

Run it with:

```bash
python evals/run_heldout_eval.py
```

## Contents

- `sources/` holds upstream files, unmodified, under `<repository>/<commit>/`. Every file keeps its own licence header. All of them are MIT licensed.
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
| `P256` | A low-level call to precompile `0x100`, or a call to a P-256 verification function such as `P256.verify`, `WebAuthn.verify` or `FCL_ecdsa.ecdsa_verify` |
| `ECDSA` | A call to an ECDSA library recovery function such as `recover` or `tryRecover`, written as `ECDSA.recover(...)` or attached as `hash.recover(...)` |
| `SIGNATURE_CHECKER` | A call to a signature checker function such as `isValidSignatureNow`, from OpenZeppelin `SignatureChecker` or Solady `SignatureCheckerLib` |
| `RSA` | A call to an RSA verification function |
| `ERC1271` | An external call that asks another contract to validate a signature: `isValidSignature` in Solidity or assembly, or a call to an ERC-6492 verifier |
| `ERC2612_PERMIT` | An external `permit(owner, spender, value, deadline, v, r, s)` call |

Further rules:

- A precompile call is labelled however the address is written: hex, decimal, `address(N)`, or a constant.
- The label goes on the line that holds the call keyword or the function name. For a call that spans lines, that is the line with `staticcall(`, `call(`, or `.tryRecover(`.
- Declarations are not sinks. A constant that holds a precompile address, a `using` directive, an import, and a function definition are not labelled.
- References that do not verify anything are not sinks. Types, errors, selectors and hashing helpers such as `ECDSA.RecoverError` or `toEthSignedMessageHash` are not labelled.
- Calls to other precompiles, such as identity at `0x04`, are not sinks.

## Scoring

A scanner finding is a true positive when its file, line and kind match a label. A finding with no matching label is a false positive. A label with no matching finding is a false negative. Several scanner patterns of one kind on one line count once.

## Known misses

The scanner does not report 12 of the 43 labelled sinks. All 12 are `ERC1271` calls in Solady `SignatureCheckerLib` that are written in assembly: the code stores the `isValidSignature` selector in memory and makes a raw `staticcall` to the signer, or calls an ERC-6492 verifier at a fixed address. The scanner recognises ERC-1271 calls written in Solidity, as a member call or through `abi.encodeCall` or `abi.encodeWithSelector`. It does not follow selectors through memory in assembly.

No rule has been added for these lines, because a rule shaped to this one file would make the benchmark meaningless.

## Limits

- The set is small: 13 files. Treat the numbers as a measurement on these files, not as an estimate for all Solidity code.
- One file, Solady `SignatureCheckerLib`, holds 18 of the 43 labels, so it has a large effect on the aggregate.
- The labels and the scanner rules have the same author. The labels follow the written rules above, but they have not been reviewed independently.
- Scanner rules must not be written for a specific file in this directory. Changes should target a general pattern, with their own unit tests.

## Adding a source

1. Pick a permissively licensed upstream file and a commit.
2. Copy the file, unmodified, to `sources/<repository>/<commit>/`.
3. Add an entry to `manifest.json` with the pin, the SHA-256 and the labels.
4. Run `python evals/run_heldout_eval.py --update-readme` to update the README numbers.
5. Run `python evals/website_benchmarks.py` to update the figures the website homepage shows.
6. Run `pytest`.
