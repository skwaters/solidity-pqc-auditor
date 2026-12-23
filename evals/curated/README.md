# Labels from another project, and the scanner beside them

The [`ethereum/pq-chain-analysis`](https://github.com/ethereum/pq-chain-analysis) project publishes a curated list of 433 mainnet contracts. Each was read from its source or its bytecode and labelled with how it checks an ECDSA signature. The people and agents who wrote those labels had not seen this scanner, so the list is a set of answers nobody here wrote.

`evals/curated_check.py` imports the labels, splits the addresses in two, scans a half from Sourcify and compares each verdict with its label.

## Files

| File | What it holds |
| :--- | :--- |
| `their_labels.json` | Their labels: address, their names for the protocol and the contract, and five of their fields. Their free text (`evidence` and the like) is not kept. |
| `split.json` | The two halves, the seed, and the addresses that had been compared before the split. |
| `open_results.json` | What the scanner found at each address of the open half, in the fourth scan. No source is kept. |
| `first_scan/open_results.json` | The same for the first scan, kept as it was written. |
| `second_scan/open_results.json` | The same for the second scan, kept as it was written. |
| `third_scan/open_results.json` | The same for the third scan, kept as it was written. |
| `held_results.json` | What the scanner found at each address of the held half, in its one scan. No source is kept. |

The held half was scanned once, on 22 December 2026. What it found is [below](#the-held-half-scanned-once).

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

That measurement has been made. The held half was scanned once, on 22 December 2026, after the last change to the scanner (#185) and the last rule (#187) were merged. A change made after that date cannot be scored on it as unseen.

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

### The order of the two checks

Two of their labels say which check comes first, and a finding that accepts a key holder or a contract signer now says it too (`signer_order`, #185). A second rule compares the two. It is `order_outcome` in `evals/curated_check.py`.

| Their label | The order it names |
| :--- | :--- |
| `ecrecover_first_then_1271` | `KEY_FIRST` |
| `code_check_first` | `CODE_FIRST` |

The order agrees when their order is among the orders read on the lines of the address. A contract can hold lines of both orders, so theirs has only to be one of them. It differs when an order was read and theirs is not among them. When no line had an order read, the row is counted as not read, and neither agrees nor differs. An `UNDETERMINED` verdict is counted as not settled here too, and an address that was not scanned as not scanned. Their other three labels name no order and are not compared.

`order_agrees_strictly` is narrower: their order must be the only one read.

This rule was written on 21 December 2026. It is not a blind rule for the open half: the scanner's reading of the order was built and checked against the sources of open addresses with these two labels. It was written and committed before the held half was scanned, so the held half scores it blind.

## The open half

The open half has been scanned four times. The first scan is the measurement. The second was made after the eight differences of the first had been read and one cause among them fixed, so it shows what the fix did and is not a blind figure. The third was made after two more causes were fixed, and is not a blind figure either. Nor is the fourth, made after one of those two fixes was narrowed and the order of the two checks was added.

### First scan

Scanned on 16 December 2026, after the labels, the split and the rule were committed. Of the 221 addresses, 154 were scanned. 66 are not verified on Sourcify and 1 has source the scanner cannot use.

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

Of the eight verdicts that were not settled, six are a proxy whose implementation is not verified on Sourcify. The other two are Angstrom and Bebop, where a `permit` call is passed to a token the source does not hold.

### The eight differences, read

The verified source of each of the eight was read on 16 December 2026. Line numbers are those of the source Sourcify holds.

| Address | Their label | First verdict | What the source shows | Whose answer holds |
| :--- | :--- | :--- | :--- | :--- |
| `0x0632dcc37b1fabf2cad20538a5390d23c830962e` Safe | `signer_selects_scheme` | `NO_SIGNATURE_CHECK` | Contract `Proxy`, 1 source. Its unnamed fallback function runs the code at `masterCopy` with `delegatecall`. | The verdict was wrong. |
| `0x4aa42145aa6ebf72e164c9bbc74fbd3788045016` xDAI bridge | `ecrecover_only` | `NO_SIGNATURE_CHECK` | Contract `EternalStorageProxy`, 1 source. The fallback function it inherits from `Proxy` runs the code at `implementation()` with `delegatecall`. | The verdict was wrong. |
| `0xdef1c0ded9bec7f1a1670819833240f027b25eff` 0x v4 | `ecrecover_only` | `NO_SIGNATURE_CHECK` | Contract `ZeroEx`. Its `fallback()` looks up a contract by the call's selector and runs it with `impl.delegatecall(msg.data)`. None of its 80 published sources holds an `ecrecover`. | The verdict was wrong. |
| `0x0000000000bbf5c5fd284e657f01bd000933c96d` Velora Delta | `code_check_first` | `NO_SIGNATURE_CHECK` | Contract `Adapter`. Its `fallback()` (`Adapter.sol` line 122) looks up a module by selector and runs it with `delegatecall`. | The verdict was wrong. |
| `0x080bf510fcbf18b91105470639e9561022937712` 0x v2 | `signer_selects_scheme` | `KEY_ONLY_PATH` | Contract `Exchange`. `isValidSignature` (line 2521) reads a type from the last byte of the signature. Two types go to `ecrecover` (lines 2581 and 2599). `Wallet` (line 2613) asks the signer's own contract, `Validator` (line 2628) asks a contract the signer approved, and `PreSigned` (line 2645) reads what an earlier transaction stored. | Theirs. The scanner does not see a contract asked through an encoded selector and an assembly `staticcall`, so it called every check key-only. |
| `0x8d12a197cb00d4747a1fe03395095ce2a5cc6819` EtherDelta | `signer_selects_scheme` | `KEY_ONLY_PATH` | Contract `EtherDelta`. `trade`, `availableVolume` and `cancelOrder` each accept `orders[user][hash] \|\| ecrecover(...) == user`. `order` (line 246) records an order under `msg.sender` with no signature. | Both, to two questions. Every signature check is key-only, as the verdict says. A contract account can still trade, through `order`, as their label says. |
| `0x271682deb8c4e0901d1a1550ad2e64d568e69909` Chainlink VRF v2 | `n/a` | `KEY_ONLY_PATH` | Contract `VRFCoordinatorV2`. Both `ecrecover` calls are in `VRF.sol`, in `ecmulVerify` and `verifyLinearCombinationWithGenerator`. They use the precompile to multiply a curve point while a randomness proof is verified. No account's signature is checked. | Theirs. The scanner reports any reached `ecrecover` as a check of an account's signature. |
| `0xd7f86b4b8cae7d942340ff628f82735b7a20893a` Chainlink VRF v2.5 | `n/a` | `KEY_ONLY_PATH` | Contract `VRFCoordinatorV2_5`. The same two functions of `VRF.sol`, here named `_ecmulVerify` and `_verifyLinearCombinationWithGenerator`. | Theirs, for the same reason. |

For the first four the label itself was not checked: the code that holds the signature checks is in other contracts, which were not fetched. What the reading shows is that the verdict had no ground. Each of the four hands the calls it does not recognise to other code, Sourcify answers that it is not a proxy, and so only the forwarding contract was scanned.

Seven of the eight are the scanner's error and one is a difference in the question. None was found to be an error in their label.

### Second scan

The scanner now says when a fallback function of a contract reaches a `delegatecall` (#173). An address is `UNDETERMINED` when its contract forwards and Sourcify names no implementation, or when an implementation forwards in its turn, unless a key-only check was found in what was scanned. The open half was scanned again with that change on 16 December 2026. No source and no reported line differs from the first scan.

| Their label | Rows | Scanned and settled | Agree | Strictly | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_only` | 98 | 54 | 54 | 50 | 0 | 6 | 38 |
| `signer_selects_scheme` | 33 | 25 | 23 | 23 | 2 | 3 | 5 |
| `ecrecover_first_then_1271` | 7 | 6 | 6 | 5 | 0 | 1 | 0 |
| `code_check_first` | 6 | 4 | 4 | 4 | 0 | 1 | 1 |
| `n/a` | 77 | 53 | 51 | 51 | 2 | 1 | 23 |
| All | 221 | 142 | 138 | 133 | 4 | 12 | 67 |

Five addresses changed, and no other. The four forwarding contracts above went from `NO_SIGNATURE_CHECK` to `UNDETERMINED`, so four differences became four verdicts that are not settled. `KeeperRegistry2_1` (`0x6593c7de001fc8542bb1703532ee1e5aa0d458fd`) kept `KEY_ONLY_PATH`, and its key-only checks are no longer said to be every check, because it forwards too. No agreement was lost.

59 of the 154 scanned contracts forward their calls. Sourcify names an implementation for 54 of them, and the scanner sees the forwarding in each of those 54 without being told. The other five are the five above.

The four differences that remain are 0x v2, EtherDelta and the two Chainlink coordinators. The fix does not touch them.

### Third scan

Two more changes to the scanner followed from the reading above. It now reads a signature function that is encoded through an interface written around an address, which is how the 0x v2 `Exchange` asks a wallet or a validator contract (#177). And an `ecrecover` call whose hash is a literal zero, or whose hash or `s` is worked out with `mulmod`, is answered as arithmetic on a curve point (`NOT_APPLICABLE`) and no longer as a key recovery (#179). The open half was scanned again with both on 16 December 2026. No source differs from the second scan.

| Their label | Rows | Scanned and settled | Agree | Strictly | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_only` | 98 | 54 | 53 | 49 | 1 | 6 | 38 |
| `signer_selects_scheme` | 33 | 25 | 24 | 24 | 1 | 3 | 5 |
| `ecrecover_first_then_1271` | 7 | 6 | 6 | 5 | 0 | 1 | 0 |
| `code_check_first` | 6 | 4 | 4 | 4 | 0 | 1 | 1 |
| `n/a` | 77 | 53 | 53 | 53 | 0 | 1 | 23 |
| All | 221 | 142 | 140 | 135 | 2 | 12 | 67 |

The verdict agrees with their label for 140 of the 142 settled addresses, and for 135 strictly. Leaving out the eight addresses compared before the split: 133 of 135, and 128 strictly.

Four addresses changed, and no other. Three differences went and one agreement was lost.

| Address | Their label | Second verdict | Third verdict | Beside their label |
| :--- | :--- | :--- | :--- | :--- |
| `0x080bf510fcbf18b91105470639e9561022937712` 0x v2 | `signer_selects_scheme` | `KEY_ONLY_PATH` | `CONTRACT_SIGNERS_ACCEPTED` | Agrees now. The two encoded `isValidSignature` calls (lines 2674 and 2745) are reported, and all four checks are answered `KEY_OR_CONTRACT`. |
| `0x271682deb8c4e0901d1a1550ad2e64d568e69909` Chainlink VRF v2 | `n/a` | `KEY_ONLY_PATH` | `NO_SIGNATURE_CHECK` | Agrees now. Both `ecrecover` lines are answered `NOT_APPLICABLE`. |
| `0xd7f86b4b8cae7d942340ff628f82735b7a20893a` Chainlink VRF v2.5 | `n/a` | `KEY_ONLY_PATH` | `NO_SIGNATURE_CHECK` | Agrees now, for the same reason. |
| `0xcd351d3626dc244730796a3168d315168ebf08be` Chainflip | `ecrecover_only` | `KEY_ONLY_PATH` | `NO_SIGNATURE_CHECK` | Differs now. It agreed before. |

### The agreement that was lost

Chainflip's `KeyManager` was read on 16 December 2026. Its `consumeKeyNonce` (`KeyManager.sol` line 81) passes the signature it is given to `verifySignature` in `SchnorrSECP256K1.sol`, and so does the modifier on `setAggKeyWithAggKey`. That function checks a Schnorr signature made with the protocol's aggregate key, and it does so at line 137 with the arithmetic the VRF uses:

```solidity
address recoveredAddress = ecrecover(
    bytes32(Q - mulmod(signingPubKeyX, signature, Q)),
    (pubKeyYParity == 0) ? 27 : 28,
    bytes32(signingPubKeyX),
    bytes32(mulmod(msgChallenge, signingPubKeyX, Q))
);
```

This is a signature check, and only the holder of a secp256k1 key can pass it. The scanner cannot tell the line from the VRF's `verifyLinearCombinationWithGenerator`: the two compute the same thing, `c·P + s·G`, and compare its address with one they were given. Their labels tell the two apart by what the result is used for, a signature that authorises a call here and a proof of randomness there.

So #179 moved all three contracts together. Before it, all three had `KEY_ONLY_PATH`, with a note that wrongly said a signer is recovered. After it, all three have `NO_SIGNATURE_CHECK`. Each of the two fits one reading of the question:

- No account is recovered or asked on such a line. The key is passed in, as it is to a P-256 or an RSA verification, which is what `NOT_APPLICABLE` says.
- A check is made that only the holder of a secp256k1 key can pass, which is what `KEY_ONLY_PATH` is defined to report. That holds for the Chainflip contract, and it holds for the VRF coordinators too: only the oracle's key can produce a proof that passes.

Which of the two the scanner should say is open. Until it is settled, the verdict `NO_SIGNATURE_CHECK` says less about the Chainflip contract than is true of it, and the line is still reported as a secp256k1 finding. (It was settled after this scan: see the fourth.)

The two differences that remain are EtherDelta and Chainflip.

### Fourth scan

Three changes followed the third scan.

- The question left open above was settled (#183). An `ecrecover` call whose hash or `s` is worked out with `mulmod` checks an equation that only the holder of a secp256k1 key can satisfy. It is answered as a key check again (`KEY_ONLY`), and its note says that an equation is checked, as a Schnorr signature or a proof is verified, where it used to say that a signer is recovered. Only a call whose hash is a literal zero stays `NOT_APPLICABLE`: it multiplies a point, and anyone can work that product out.
- A finding that accepts a key holder or a contract signer says which check is tried first (#185).
- The comparison has a rule for that order (#187, [above](#the-order-of-the-two-checks)).

The open half was scanned again on 21 December 2026. No source differs from the third scan.

| Their label | Rows | Scanned and settled | Agree | Strictly | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_only` | 98 | 54 | 54 | 50 | 0 | 6 | 38 |
| `signer_selects_scheme` | 33 | 25 | 24 | 24 | 1 | 3 | 5 |
| `ecrecover_first_then_1271` | 7 | 6 | 6 | 5 | 0 | 1 | 0 |
| `code_check_first` | 6 | 4 | 4 | 4 | 0 | 1 | 1 |
| `n/a` | 77 | 53 | 51 | 51 | 2 | 1 | 23 |
| All | 221 | 142 | 139 | 134 | 3 | 12 | 67 |

The verdict agrees with their label for 139 of the 142 settled addresses, and for 134 strictly. Leaving out the eight addresses compared before the split: 132 of 135, and 127 strictly.

Three addresses changed, and no other. One difference went and two came back, so the fourth scan agrees at one address fewer than the third.

| Address | Their label | Third verdict | Fourth verdict | Beside their label |
| :--- | :--- | :--- | :--- | :--- |
| `0xcd351d3626dc244730796a3168d315168ebf08be` Chainflip | `ecrecover_only` | `NO_SIGNATURE_CHECK` | `KEY_ONLY_PATH` | Agrees again. Line 137 of `SchnorrSECP256K1.sol` is answered `KEY_ONLY`. |
| `0x271682deb8c4e0901d1a1550ad2e64d568e69909` Chainlink VRF v2 | `n/a` | `NO_SIGNATURE_CHECK` | `KEY_ONLY_PATH` | Differs again. Line 439 of `VRF.sol`, in `verifyLinearCombinationWithGenerator`, is answered `KEY_ONLY`. Line 274, in `ecmulVerify`, stays `NOT_APPLICABLE`. |
| `0xd7f86b4b8cae7d942340ff628f82735b7a20893a` Chainlink VRF v2.5 | `n/a` | `NO_SIGNATURE_CHECK` | `KEY_ONLY_PATH` | Differs again, for the same reason. Line 442 is answered `KEY_ONLY`, and line 280 stays `NOT_APPLICABLE`. |

### What the fourth scan gave up

The scanner still cannot tell Chainflip's line from the VRF's by its text, so one answer serves for both. #183 chose the answer that is true of both lines: a check that only the holder of a secp256k1 key can pass. For Chainflip that is what their label says. For the two coordinators it is not what their label says. They label them `n/a`, because no account's signature is checked there, and the verdict is `KEY_ONLY_PATH`.

The two answers are to two questions. Their label asks whether an account signs, and at a coordinator an oracle proves a random value. The verdict asks whether a check rests on a secp256k1 key, and this one does: the proof is made with the oracle's key. By the rule of this comparison the two rows still count as differences, and they are counted so. The figure is one lower than the third scan's, and it was lowered by a choice, not by a discovery in the sources.

The three differences that remain are EtherDelta and the two Chainlink coordinators.

### The order of the two checks, in the fourth scan

13 rows of the open half have one of their two labels that name an order.

| Their label | Rows | Order read | Agree | Strictly | Differ | Not read | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_first_then_1271` | 7 | 6 | 6 | 6 | 0 | 0 | 1 | 0 |
| `code_check_first` | 6 | 3 | 3 | 3 | 0 | 1 | 1 | 1 |
| Both | 13 | 9 | 9 | 9 | 0 | 1 | 2 | 1 |

An order was read at nine of the 13 addresses, and at all nine it is the order their label names. Four of the nine are among the eight addresses compared before the split. Leaving those out: five of five. This is not a blind figure, because the reading of the order was built against these sources. The held half is where it is measured, [below](#the-order-of-the-two-checks-in-the-held-half).

The one address where no order was read is Lido stETH (`0xae7ab96520de3a18e5e111b5eaab095312d7fe84`), labelled `code_check_first`. Line 110 of `StETHPermit.sol` is reported as the ERC-1271 check and also calls the function that holds the key recovery. Both checks are then on one line, and the scanner does not put two checks on one line in order.

An order was also read at three addresses whose label names none. All three are labelled `signer_selects_scheme`, and they are not compared. At Angstrom the order is `CODE_FIRST`, from Solady's `SignatureCheckerLib`. At the 0x v2 `Exchange` and at Bebop it is `KEY_FIRST`, and there the word says less than it seems to: a type in the signature chooses the check, and the branch for a key is written before the branch for a contract. What `KEY_FIRST` claims still holds at both, since a key holder's signature passes whether or not the address has code. But the key is not tried first and a contract asked second. The signer chooses, as their label says.

### A wider rule for forwarding, measured and not added

The scanner says a contract forwards when a fallback function reaches a `delegatecall`. Two other shapes had been listed here as a limit: a `delegatecall` that only a named function reaches, and a fallback function that reaches a `call`. Both were measured on 21 December 2026, on the sources of the 187 contracts the fourth scan read: the contract at each of the 154 scanned addresses, and their implementations. The sources were fetched for the measurement and are not kept, so no test holds these counts.

- **A fallback function reaches a `call` and no `delegatecall`** in 4 contracts. Three are Safe singletons, whose fallback function passes the call to a handler contract. The fourth is a router whose fallback function is a swap callback. Code reached with `call` runs as another contract, with its own storage, so a check made there is not a check this contract makes.
- **A named function reaches a `delegatecall`, and the fallback function does not,** in 19 contracts. Seven do it to upgrade themselves (`upgradeTo`, `upgradeToAndCall`). Five call themselves (`address(this).delegatecall`, as a `multicall` does). Two only simulate a call and revert. Two run an initialiser during an upgrade that their governance approved. The other three are the Safe singletons again, which run a target that the owners signed for or that an enabled module chose.

That is 20 contracts, and none of them hands on a call it does not recognise. 37 rows of the open half rest on them. All 37 are settled, and all 37 agree with their label. Counted as forwarding, 26 of those verdicts would become `UNDETERMINED`, and the other 11, which are `KEY_ONLY_PATH`, could no longer be said to cover every check. None of the 12 verdicts that are not settled today would be settled. So neither shape is counted as forwarding, and the scanner was not changed.

## The held half, scanned once

The held half was scanned on 22 December 2026, once. Nothing about its 212 addresses had been looked at before: no source, no verdict, and no row of their file set beside a verdict.

- **The scanner** was the one on `main` at commit `753059bbb587ecb1e7f863fb90ca7635c5c120f6`. No file under `src/` differs from the scanner that made the fourth scan of the open half.
- **Before the scan,** every seventh address of the open half, 32 in all, was scanned again. Each gave the record the fourth scan stored, so the scanner and Sourcify answered as they had the day before.
- **The result** is `held_results.json`, committed as the scan wrote it. Its SHA-256 is `5c3d45a1793c4a320e1518ef83f2a065ddf99db8f3a74ddaa51a08ddd80be7e4`.
- **After the scan,** nothing in the scanner and no rule of the comparison was changed. The pull request that holds the result (#195) changes no file under `src/`.

Of the 212 addresses, 143 were scanned. 68 are not verified on Sourcify and 1 has source the scanner cannot use.

| Their label | Rows | Scanned and settled | Agree | Strictly | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_only` | 97 | 59 | 59 | 53 | 0 | 6 | 32 |
| `signer_selects_scheme` | 29 | 23 | 22 | 22 | 1 | 0 | 6 |
| `ecrecover_first_then_1271` | 5 | 5 | 5 | 4 | 0 | 0 | 0 |
| `code_check_first` | 4 | 2 | 2 | 2 | 0 | 0 | 2 |
| `n/a` | 77 | 44 | 44 | 44 | 0 | 4 | 29 |
| All | 212 | 133 | 132 | 125 | 1 | 10 | 69 |

In the held half the verdict agrees with their label for 132 of the 133 settled addresses, and for 125 strictly. The fourth scan of the open half, with the same scanner, gave 139 of 142.

| Their confidence | Rows | Scanned and settled | Agree | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| high | 147 | 112 | 111 | 1 | 4 | 31 |
| medium | 32 | 19 | 19 | 0 | 1 | 12 |
| low | 33 | 2 | 2 | 0 | 5 | 26 |

### What is blind in the held figure, and what is not

The rule for the verdict was written before any address of the split was scanned. The five changes to the scanner that followed the first scan of the open half (#173, #177, #179, #183 and #185) and the rule for the order (#187) were all merged before this scan. So the held figure scores those changes on answers that had not been seen.

The addresses were unseen, but not all of their code was. Many addresses on their list run the same contract. Of the 143 held addresses that were scanned, 32 run only contracts whose sources the fourth scan had already read at an open address: 30 of those agree and 2 are not settled. The other 111 each hold at least one contract whose sources had not been read before. Among those 111, the verdict agrees for 102 of the 103 that are settled, 1 differs and 8 are not settled.

Whole sets of sources are compared here, by their digest. A set that had not been read can still hold a library file of the same name as one that had, such as OpenZeppelin's `ECDSA.sol`, so 102 of 103 is the figure for contracts not read before and not for lines never seen.

### The one difference, read after the scan

This reading was done after the scan was stored. It changed nothing in the scanner or in the counts.

| Address | Their label | Verdict | What the source shows | Who is right |
| :--- | :--- | :--- | :--- | :--- |
| `0x06ef1dcf87e419c48b94a331b252819fadbd63ef` Aztec Network L1 governance | `signer_selects_scheme` | `KEY_ONLY_PATH` | Contract `GovernanceProposer`, 47 sources. `signalWithSig` (line 165 of `EmpireBase.sol`) checks the current proposer's signature with `ECDSA.recover` (line 25 of `SignatureLib.sol`). No source holds an ERC-1271 call. `signal` (line 153) passes an empty signature, and `_internalSignal` then asks only that `msg.sender` is the current proposer. | Both, to two questions. Every signature check is key-only, as the verdict says. The proposer can signal with a call and no signature, which is the other way their label names. |

This is the difference EtherDelta shows in the open half: a route with no signature beside a signature check that only a key holder can pass. The scanner reports signature checks, so it does not see the route. Whether a proposer at Aztec can be a contract was not checked.

### What was not settled, and what was not scanned

Ten verdicts are `UNDETERMINED`. Seven are a proxy whose implementation is not verified on Sourcify. The other three pass every call on (`Proxy`, `EternalStorageProxy` and `Proxy`), and no implementation was followed for them.

69 addresses were not scanned, so 79 of the 212 rows give no comparison. As in the open half, they are not a sample of the rest: 26 of the 33 low-confidence rows were not scanned, and only 2 were settled. The held figure says almost nothing about the rows they are least sure of.

### The order of the two checks, in the held half

Nine rows of the held half have one of their two labels that name an order.

| Their label | Rows | Order read | Agree | Strictly | Differ | Not read | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ecrecover_first_then_1271` | 5 | 5 | 5 | 5 | 0 | 0 | 0 | 0 |
| `code_check_first` | 4 | 2 | 2 | 2 | 0 | 0 | 0 | 2 |
| Both | 9 | 7 | 7 | 7 | 0 | 0 | 0 | 2 |

An order was read at seven of the nine addresses, and at all seven it is the order their label names. The other two are not verified on Sourcify. This is the blind figure for the order: the reading (#185) and the rule (#187) were fixed before these sources were fetched. Seven rows are few. Two of the seven are Uniswap's Permit2 at two addresses. At Sky's two tokens the proxy had been read at an open address, and the implementations, which hold the checks, had not. None of the seven contracts that hold a check had been read before.

An order was also read at two addresses whose label names none: Tokenlon's `AMMWrapperWithPath` (`0x4a14347083b80e5216ca31350a2d21702ac3650d`) and Ethena's `EthenaMinting` (`0xe3490297a08d6fc8da46edb7b6142e4f461b62d3`). Both are labelled `signer_selects_scheme`, both were read as `KEY_FIRST`, and neither is compared. Their sources were not read by hand.

### Both halves together

| Half | Rows | Scanned and settled | Agree | Strictly | Differ | Not settled | Not scanned |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Open, fourth scan | 221 | 142 | 139 | 134 | 3 | 12 | 67 |
| Held, its one scan | 212 | 133 | 132 | 125 | 1 | 10 | 69 |
| Both | 433 | 275 | 271 | 259 | 4 | 22 | 136 |

Across their whole list the verdict agrees for 271 of the 275 settled addresses. Only the held row is blind. The four differences are EtherDelta, Aztec's `GovernanceProposer` and the two Chainlink coordinators. For the order of the two checks, both halves give 16 of 16 read, out of 22 rows that name one.

## Limits

- A difference is a question, not an error on either side. Their labels are written by agents, and they rate 65 of the 433 low.
- The two do not ask the same thing. Their label describes what a contract was seen to do on chain, for the use that put it on their list. A verdict describes every check the source reaches. A contract labelled `n/a` can hold a reached `ecrecover` that was never called in their window.
- The order of the two checks is read from the text. Two checks on one line are not put in order, as at Lido stETH. Where a type in the signature chooses the check, the order read is the order the branches are written in, as at the 0x v2 `Exchange`.
- A verdict of `KEY_ONLY_PATH` is about signature checks. It does not say a contract account is shut out: EtherDelta has a route with no signature at all.
- A contract that runs other code from a named function only, or with `call`, is not counted as forwarding. That is a choice, and the measurement behind it is above.
- An `ecrecover` call that checks an equation gets one answer, `KEY_ONLY`, whether it verifies a Schnorr signature, as in Chainflip's `KeyManager`, or a proof, as in Chainlink's VRF. Their labels tell the two apart by what the result is used for.
- Sourcify does not have every contract. A row they read from bytecode cannot be scanned.
- The eight addresses seen before the split are in the open half, so its figures are not wholly blind. The held half was, on the one day it was scanned. It is not unseen any more: a change to the scanner made after 22 December 2026 cannot be scored on it as a blind figure.
- An address that was unseen can run code that was not. 32 of the 143 scanned addresses of the held half run only contracts already read in the open half.
- Agreement is by a coarse rule: one of three kinds of verdict beside one of five labels. 271 of 275 says the two seldom contradict each other. It does not say every line was found, and 158 of the 433 addresses gave no comparison at all.

## Commands

```
PYTHONPATH=src python evals/curated_check.py import --csv <their file> --commit <commit>
PYTHONPATH=src python evals/curated_check.py split --seen <addresses already compared>
PYTHONPATH=src python evals/curated_check.py scan
PYTHONPATH=src python evals/curated_check.py compare
```
