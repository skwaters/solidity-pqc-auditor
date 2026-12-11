# Untouched benchmark split

This directory measures the scanner on files it had never been run on. Each file was chosen, pinned and labelled by hand before the first scan. The figures are reported apart from the held-out benchmark in `evals/heldout_dataset/` and are not added to it.

Run it with:

```bash
python evals/run_heldout_eval.py --split untouched
```

## Why a separate split

The held-out benchmark has 48 files, and its notes list where it is a weak test: some scanner rules were written after the author had read files in that set, and some files were known misses when a rule was added. A file here has neither problem at the time of its first scan. Keeping the split apart means the 48-file figures stay comparable with earlier releases, and these figures are not diluted by them.

## How the files were chosen

1. A list of 12 candidate files was written from projects that are in none of the other sets: not in the held-out benchmark, the tracked corpus or the golden fixtures. The list was meant to cover libraries, consumers and controls, and several sink kinds.
2. Each candidate needed a permissive licence in its SPDX header: MIT, BSD-3-Clause or Apache-2.0.
3. Each file was pinned to the head commit of its repository's default branch on 2026-12-11 and copied unmodified.
4. Every sink was labelled by reading the source, under the labelling rules in `evals/heldout_dataset/README.md`. Labels were checked against the file only for the hash and for the label text being on its line. That check does not run the scanner.
5. The files, pins and labels were committed in `a3889c4`. The scanner was first run on them after that commit.
6. No file was dropped and no label was changed after the scan. No scanner rule was changed for this split. The scanner was at commit `788cf6f`.

One candidate was replaced before any scan. ZeroDev Kernel `ECDSAValidator.sol` no longer exists on the repository's default branch, so Sound `SuperMinter.sol`, the next file on the list, took its place.

## Contents

- `sources/` holds the upstream files, unmodified, under `<repository>/<commit>/`.
- `manifest.json` has the same format as the held-out manifest: repository, ref, commit, upstream path, licence, SHA-256, role and labelled sinks.

| Source | Upstream file | Role | Labelled | Reported |
| :--- | :--- | :--- | ---: | ---: |
| `circle-signature-checker` | circlefin/stablecoin-evm `SignatureChecker.sol` | library | 2 | 0 |
| `sequence-signature-validator` | 0xsequence/wallet-contracts `SignatureValidator.sol` | library | 3 | 3 |
| `celestia-blobstream` | celestiaorg/blobstream-contracts `Blobstream.sol` | consumer | 1 | 1 |
| `nouns-erc721-checkpointable` | nounsDAO/nouns-monorepo `ERC721Checkpointable.sol` | consumer | 1 | 1 |
| `boring-batchable` | bartjellema/BoringSolidity `BoringBatchable.sol` | consumer | 1 | 1 |
| `metamask-delegation-manager` | MetaMask/delegation-framework `DelegationManager.sol` | consumer | 2 | 2 |
| `farcaster-signatures` | farcasterxyz/contracts `Signatures.sol` | consumer | 1 | 1 |
| `fcl-elliptic` | rdubois-crypto/FreshCryptoLib `FCL_elliptic.sol` | library | 8 | 8 |
| `maci-pairing` | privacy-ethereum/maci `Pairing.sol` | library | 3 | 3 |
| `sound-super-minter` | soundxyz/sound-protocol `SuperMinter.sol` | consumer | 1 | 1 |
| `nomad-excessively-safe-call-control` | nomad-xyz/ExcessivelySafeCall `ExcessivelySafeCall.sol` | control | 0 | 0 |
| `prb-proxy-control` | PaulRBerg/prb-proxy `PRBProxy.sol` | control | 0 | 0 |

## Result of the first run

The scanner reported 21 of the 23 labelled sinks, and 21 of its 22 findings match a label. Neither control has a finding.

| Cause | Kind | Where |
| :--- | :--- | :--- |
| Call to a recovery library the scanner has no rule for | `ECDSA` | Circle `SignatureChecker`, line 44: `ECRecover.recover(digest, signature)`. `ECRecover` is Circle's own library. The scanner knows recovery libraries by name, and this name is not one of them. |
| ERC-1271 call reported on a different line from its label | `ERC1271` | Circle `SignatureChecker`, lines 64 to 70: `signer.staticcall(abi.encodeWithSelector(IERC1271.isValidSignature.selector, ...))`. The labelling rule puts the label on the line with `staticcall(`, line 64. The scanner reports line 66, where `isValidSignature.selector` is written. |

The second row is also the one false positive. The scanner found that call, but a finding counts only when its line and kind match a label, so the finding on line 66 matches nothing and the label on line 64 is missed. The scoring was not relaxed for it.

## Limits

- The split is small: 12 files and 23 labels. One missed label moves recall by about 4 percentage points. Treat the figures as a measurement on these files, not as an estimate for all Solidity code.
- FreshCryptoLib `FCL_elliptic` holds 8 of the 23 labels, all of one kind.
- The files are not a random sample. The author picked them by hand from projects the author could name, so well-known projects are over-represented. Five sink kinds have no label here: `BLS12_PRECOMPILE`, `P256`, `RSA`, `ERC721_PERMIT` and `PERMIT2`.
- Two files are adapted from files in the other sets, as their own headers say. Nouns `ERC721Checkpointable` (1 label) uses code from Compound `Comp.sol`, which is in the held-out benchmark. Circle `SignatureChecker` (2 labels) is adapted from OpenZeppelin `SignatureChecker`, which is a golden fixture. Without these two files the result is 20 of 20 labelled sinks reported, with no false positive.
- Common idioms repeat across projects. MACI `Pairing` calls the BN254 precompiles the same way as the pairing library inside the golden Groth16 verifier.
- A scanner rule from an earlier round names the FreshCryptoLib function `FCL_ecdsa.ecdsa_verify`. `FCL_elliptic` is a different file and does not call that function.
- The labels and the scanner rules have the same author, and the labels have not been reviewed independently.
- The split is untouched only for its first run. Any scanner rule written after commit `a3889c4` is written with these results known. If a later change alters the figures, this file must say so and keep the first-run result above.

## Changing this split

- Do not write a scanner rule for a specific file in this directory.
- Do not add files to this split. A new round of untouched files goes in its own directory, with its files and labels committed before its first scan.
- After a scanner change, run `python evals/run_heldout_eval.py --split untouched --update-readme` and `python evals/website_benchmarks.py`, and update the result section here if a figure changed.
