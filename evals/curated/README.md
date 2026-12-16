# Labels from another project, and the scanner beside them

The [`ethereum/pq-chain-analysis`](https://github.com/ethereum/pq-chain-analysis) project publishes a curated list of 433 mainnet contracts. Each was read from its source or its bytecode and labelled with how it checks an ECDSA signature. The people and agents who wrote those labels had not seen this scanner, so the list is a set of answers nobody here wrote.

`evals/curated_check.py` imports the labels, splits the addresses in two, scans a half from Sourcify and compares each verdict with its label.

## Files

| File | What it holds |
| :--- | :--- |
| `their_labels.json` | Their labels: address, their names for the protocol and the contract, and five of their fields. Their free text (`evidence` and the like) is not kept. |
| `split.json` | The two halves, the seed, and the addresses that had been compared before the split. |
| `open_results.json` | What the scanner found at each address of the open half. No source is kept. |

There is no `held_results.json`. The held half has not been scanned.

## Where the labels come from

- Repository: `ethereum/pq-chain-analysis`, licence CC0 1.0.
- File: `studies/top-callers-classification/results/curated_contracts.csv`
- Commit: `7fb177d92efe11c4d5e099964ea1b806d797292d`
- SHA-256 of the file: `05bc3f2f7e09b115a8e2155c4e2fb6d1b345fdb3f9010c87dea11816f2fad77c`

Their field `ecdsa_order` is the label compared here:

| Their label | Rows | What it says |
| :--- | ---: | :--- |
| `ecrecover_only` | 195 | The signature is accepted through `ecrecover` alone. |
| `signer_selects_scheme` | 62 | The signer chooses between ECDSA and another way, ERC-1271 among them. |
| `ecrecover_first_then_1271` | 12 | `ecrecover` is tried, then ERC-1271. |
| `code_check_first` | 10 | An account with code is asked through ERC-1271. Only an account without code goes to `ecrecover`. |
| `n/a` | 154 | On their list for another reason, such as a proof or a signature on another curve. |

They rate 287 rows high confidence, 81 medium and 65 low.

## The split

The addresses were divided with seed 171, label by label: for each label the addresses are put in order, shuffled with the seed and the label's name, and the first half, rounded down, is held. That gives 221 open and 212 held.

The held half is for a later measurement. A change to the scanner made after reading the open half's differences can be scored on the held half, whose answers will not have been seen. The commands refuse the held half without `--unseal-held`.

## What had been seen before the split

- The count of each value of `reliance`, `ecdsa_order`, `confidence`, `function` and `is_account` over the whole list.
- For the eight addresses that are also on the pilot survey (`evals/survey/`): their label and this scanner's verdict, both. They are `seen_before` in `split.json` and are in the open half.
- Their `evidence` text for the first 14 low-confidence rows of their file.
- Whether Sourcify has source for each of the 146 low and medium rows: 16 of the 65 low rows and 51 of the 81 medium rows. For the 16 low rows the address and the label were seen.
- No address but those eight had been scanned by this scanner.

## The rule

The rule was written before any address of the split was scanned, and after the eight comparisons above. It is `outcome` in `evals/curated_check.py`.

| Their label | The verdict agrees when it is |
| :--- | :--- |
| `ecrecover_only` | `KEY_ONLY_PATH` |
| `signer_selects_scheme`, `ecrecover_first_then_1271`, `code_check_first` | `CONTRACT_SIGNERS_ACCEPTED`, or `KEY_ONLY_PATH` with a reached check that accepts a contract signer |
| `n/a` | `NO_SIGNATURE_CHECK` |

An `UNDETERMINED` verdict is counted as not settled, whatever answers lie beneath it. An address that is not verified on Sourcify, or whose source is not usable, is counted as not scanned. Neither is counted as agreeing or differing.

`agrees_strictly` is narrower in two places. For `ecrecover_only` every reached check must be key-only (`EVERY_CHECK`). For `ecrecover_first_then_1271` and `code_check_first` the verdict must be `CONTRACT_SIGNERS_ACCEPTED`, so a key-only check beside the accepting one does not count.

## The open half

Scanned once, on 16 December 2026, after the labels, the split and the rule were committed. Of the 221 addresses, 154 were scanned. 66 are not verified on Sourcify and 1 has source the scanner cannot use.

| Their label | Rows | Scanned and settled | Agree | Strictly | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_only` | 98 | 56 | 54 | 51 | 2 | 4 | 38 |
| `signer_selects_scheme` | 33 | 26 | 23 | 23 | 3 | 2 | 5 |
| `ecrecover_first_then_1271` | 7 | 6 | 6 | 5 | 0 | 1 | 0 |
| `code_check_first` | 6 | 5 | 4 | 4 | 1 | 0 | 1 |
| `n/a` | 77 | 53 | 51 | 51 | 2 | 1 | 23 |
| All | 221 | 146 | 138 | 134 | 8 | 8 | 67 |

The verdict agrees with their label for 138 of the 146 addresses where the scanner gave a verdict that says something, and for 134 by the strict rule. Leaving out the eight addresses compared before the split: 131 of 139, and 127 strictly.

| Their confidence | Rows | Scanned and settled | Agree | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| high | 140 | 112 | 106 | 6 | 3 | 25 |
| medium | 49 | 28 | 26 | 2 | 2 | 19 |
| low | 32 | 6 | 6 | 0 | 3 | 23 |

Two things these figures do not say. They are not recall or precision: one verdict per address is set beside one label per address, and no line is checked. And the 67 addresses that were not scanned are not a sample of the rest: 23 of the 32 low-confidence rows are among them, because they rate a row low mostly when it has no verified source.

### The eight differences

None has been read yet. What follows is what the scan recorded, which says where to look.

| Address | Their label | Verdict | What the scan recorded |
| :--- | :--- | :--- | :--- |
| `0x0000000000bbf5c5fd284e657f01bd000933c96d` Velora Delta | `code_check_first` | `NO_SIGNATURE_CHECK` | Contract `Adapter`, 15 sources. No signer line found. |
| `0x0632dcc37b1fabf2cad20538a5390d23c830962e` Safe | `signer_selects_scheme` | `NO_SIGNATURE_CHECK` | Contract `Proxy`, 1 source. No implementation was found, so only the proxy was scanned. |
| `0x4aa42145aa6ebf72e164c9bbc74fbd3788045016` xDAI bridge | `ecrecover_only` | `NO_SIGNATURE_CHECK` | Contract `EternalStorageProxy`, 1 source. No implementation was found, so only the proxy was scanned. |
| `0xdef1c0ded9bec7f1a1670819833240f027b25eff` 0x v4 | `ecrecover_only` | `NO_SIGNATURE_CHECK` | Contract `ZeroEx`, 10 of 80 sources reached. No implementation was found. |
| `0x080bf510fcbf18b91105470639e9561022937712` 0x v2 | `signer_selects_scheme` | `KEY_ONLY_PATH` | Contract `Exchange`. Two `ecrecover` lines, both key-only. No line that asks a contract was found. |
| `0x8d12a197cb00d4747a1fe03395095ce2a5cc6819` EtherDelta | `signer_selects_scheme` | `KEY_ONLY_PATH` | Contract `EtherDelta`. Three `ecrecover` lines, all key-only. |
| `0x271682deb8c4e0901d1a1550ad2e64d568e69909` Chainlink VRF v2 | `n/a` | `KEY_ONLY_PATH` | Contract `VRFCoordinatorV2`. Two `ecrecover` lines, both key-only. They file it under randomness, not signatures. |
| `0xd7f86b4b8cae7d942340ff628f82735b7a20893a` Chainlink VRF v2.5 | `n/a` | `KEY_ONLY_PATH` | Contract `VRFCoordinatorV2_5`. Two `ecrecover` lines, both key-only. They file it under randomness, not signatures. |

Of the eight verdicts that were not settled, six are a proxy whose implementation is not verified on Sourcify. The other two are Angstrom and Bebop, where a `permit` call is passed to a token the source does not hold.

## Limits

- A difference is a question, not an error on either side. Their labels are written by agents, and they rate 65 of the 433 low.
- The two do not ask the same thing. Their label describes what a contract was seen to do on chain, for the use that put it on their list. A verdict describes every check the source reaches. A contract labelled `n/a` can hold a reached `ecrecover` that was never called in their window.
- The scanner does not tell `ecrecover_first_then_1271` from `code_check_first`. Both are `KEY_OR_CONTRACT` to it.
- Sourcify does not have every contract. A row they read from bytecode cannot be scanned.
- The eight addresses seen before the split are in the open half, so its figures are not wholly blind. The held half is.

## Commands

```
PYTHONPATH=src python evals/curated_check.py import --csv <their file> --commit <commit>
PYTHONPATH=src python evals/curated_check.py split --seen <addresses already compared>
PYTHONPATH=src python evals/curated_check.py scan
PYTHONPATH=src python evals/curated_check.py compare
```
