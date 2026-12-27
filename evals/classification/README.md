# Whether a classification is right

The scanner finds the lines. A model then says what each line is used for and how hard it would be to move it to a post-quantum scheme. `evals/live_eval.py` checks that the model's answer fits the schema and quotes the source. Nothing checked whether the answer was right, or whether it would have been the same from the other model. `evals/classification_accuracy.py` measures both on the 20 golden findings.

The first run found that the migration difficulty depended on which model answered. The second run tried a fix that made things worse and was dropped. The third run measures what is in the code now: the scanner settles the difficulty where its own answer decides it, and the model's value is kept only for the other lines and is shown as an estimate.

## Files

| File | What it holds |
| :--- | :--- |
| `../golden_dataset/expected_usage.json` | One hand label for each golden finding: the usage category and the migration difficulty, any value accepted beside each, and a reason for each. |
| `first_run.json` | Every answer of every arm of the first run, kept as it was written. No source is kept. |
| `second_run.json` | The same for the second run, made with prompts that were then dropped. |
| `third_run.json` | The same for the third run, made with the code as it is now. |

## What is measured

There are two classifiers. Basic mode sends one prompt with the lines around the finding. Full mode lets the model ask for the enclosing function or the nearby declarations before it answers, and it is the mode the pipeline and the stored classifications on the site use. Nothing in the product uses basic mode. It is measured because the older evaluation runs it.

The router sends a finding to `gpt-4o` when it is a precompile call or has assembly near it, and to `gpt-4o-mini` otherwise. To tell the model from the finding, each classifier is run twice, once with each model answering all 20 findings. One classifier with one model is an arm, so a run has four arms.

From the stored answers the harness works out:

- **Usage category against the label**, for each arm. An answer matches when it names the label. For two findings the label accepts other categories too, and the second figure counts those.
- **The same as routed**: for each finding, the answer of the model the router would have chosen. Full mode as routed is what the product does.
- **Whether the two models agree**: on how many findings the two arms of a classifier give the same usage category, and the same migration difficulty. This needs no label. It is counted over all 20 findings, and again over the 13 where the model decides the difficulty.
- **Migration difficulty against the label**, counted apart for the 13 findings where the model decides and the 7 where the scanner does.

## How migration difficulty is decided

For each line that checks a signer, the scanner works out who can be the signer there, with no model. Six of its answers settle the difficulty:

| The scanner's answer | Difficulty | Why |
| :--- | :--- | :--- |
| `KEY_OR_CONTRACT` | LOW | A contract signer is accepted here, so this code need not change: a signer can move to an account contract that verifies another scheme. |
| `CONTRACT_ONLY` | LOW | The signer is a contract asked through ERC-1271, so this code need not change: the signer contract can verify another scheme. |
| `KEY_ONLY` | HIGH | Only a key holder can be the signer here. This code has to change, and the signers have to move to accounts it can then accept. |
| `CALLEE_DECIDES` | HIGH | The signature is passed to another contract as v, r, s. This code and the interface the two contracts share both have to change. |
| `CONTRACT_FIXED_LENGTH` | HIGH | A contract signer is asked, but it is handed a signature of fixed length, 64 or 65 bytes, which is too short for a post-quantum signature. This code has to change to pass on a signature of any length. |
| `CALLERS_UNKNOWN` | UNKNOWN | No function in this file reaches the line, so what its callers accept is in other files. |

Where one of these holds, the finding carries the settled value and the model's own is dropped. The same line then has the same difficulty whichever model was asked. The table is `SETTLED_DIFFICULTY` in `src/schemas/audit_schema.py`.

The scanner's other answers settle nothing by themselves. `NOT_APPLICABLE` is a line that is not a check of an account's signature: a proof check, a P-256 or RSA check on a key handed to it, a bare precompile call. `NOT_REACHED` is a line a deployed contract never reaches, and `NOT_ASSESSED` is a line the scanner gave no answer for. For those the difficulty was the model's estimate in every run below. The model is given no definition of LOW, MEDIUM and HIGH, and the runs show that two models often give different values.

Of the 20 golden findings the signer answer settles 7: the three in `Safe.sol` and the one in `SignatureChecker.sol` as LOW, `CompatibilityFallbackHandler.sol` line 9 and `ERC20Permit.sol` line 15 as HIGH, and `ECDSA.sol` line 148 as UNKNOWN. In the three runs the model decided the other 13. Since 27 December 2026 a second rule settles those too, by the kind of line. It was added after the runs and is described [below](#a-second-rule-the-kind-of-line-where-no-signer-is-checked).

The settled value is only as good as the scanner's answer. That answer is worked out from one file, so a route in another file is not seen. The scale measures how far a change reaches. It does not say whether a contract can be upgraded, how many signers there are, or what a post-quantum check costs in gas.

## The labels

The 20 findings are in 10 fixture files. The labels name 10 as `AUTH_SIGNER_CHECK`, 3 as `MULTISIG_THRESHOLD`, 3 as `ZK_PROOF_VERIFICATION`, 3 as `OTHER` and 1 as `TOKEN_PERMIT`.

- The three findings in `Safe.sol` are in `checkNSignatures`, which checks one owner signature for each signature the threshold requires. The label is `MULTISIG_THRESHOLD`. A reader could argue for `AUTH_SIGNER_CHECK`, since each line checks one signer. The label takes the more specific category and does not accept the other.
- The two findings in `BLS12Verifier.sol` are in a stub that calls two BLS12-381 precompiles with empty call data. Nothing shows whether a signature or a proof is checked. The label is `OTHER`, and `AUTH_SIGNER_CHECK` and `ZK_PROOF_VERIFICATION` are accepted. These two findings cannot tell a good answer from a guess.
- The finding in `Modexp.sol` is a modular exponentiation in a function named `raise`. The label is `OTHER`.

The labels were written on 22 December 2026 by an AI model, the one that wrote this harness. They are not blind: it had read the answers of an earlier run of basic mode before it wrote them. Nobody else has checked them.

### The difficulty labels

Each finding also has a difficulty label. They were written before the second run, from the definition of LOW, MEDIUM and HIGH that the second run put in the prompts, and before any answer given under that definition had been seen. They need care in two ways.

- For the 7 findings the scanner settles, the label is the settled value and accepts no other, and the harness refuses a label that differs. A match there shows that the rule was applied. It does not show that the rule is right.
- For the other 13, the label follows a definition that the prompts no longer hold. It means something for the second run, whose models were given that definition. For the first and third runs it compares an estimate made with no definition against a label made with one, so those figures are printed by the harness and not reported here.

## The first run

Made on 22 December 2026 with the prompts as they then were, before the scanner settled any difficulty. 98 calls, $0.1112 by the token counts the endpoint reported.

| Classifier | Model | Usage matches the label | Counting an accepted category | Calls | Cost |
| :--- | :--- | ---: | ---: | ---: | ---: |
| basic | `gpt-4o-mini` | 18 of 20 | 18 of 20 | 20 | $0.0020 |
| basic | `gpt-4o` | 17 of 20 | 17 of 20 | 20 | $0.0350 |
| full | `gpt-4o-mini` | 16 of 20 | 16 of 20 | 26 | $0.0031 |
| full | `gpt-4o` | 18 of 20 | 20 of 20 | 32 | $0.0710 |
| basic | as routed | 17 of 20 | 17 of 20 | | |
| full | as routed | 16 of 20 | 18 of 20 | | |

Every arm gave an answer for all 20 findings.

Full mode as routed misses four labels:

- `ERC20Permit.sol` line 15, answered by `gpt-4o-mini`: `AUTH_SIGNER_CHECK` where the label is `TOKEN_PERMIT`. The same model in basic mode named `TOKEN_PERMIT`.
- `Safe.sol` line 329, answered by `gpt-4o-mini`: `AUTH_SIGNER_CHECK` where the label is `MULTISIG_THRESHOLD`. Lines 315 and 325 of the same function went to `gpt-4o`, because assembly is near them, and it named `MULTISIG_THRESHOLD` for both. So two lines of one function, a few lines apart, are published with different categories.
- `BLS12Verifier.sol` lines 6 and 7, answered by `gpt-4o`: `ZK_PROOF_VERIFICATION`, which the label accepts.

The two models, on the same findings:

| Classifier | Same usage category | Same migration difficulty | Same difficulty where the model decides |
| :--- | ---: | ---: | ---: |
| basic | 19 of 20 | 5 of 20 | 1 of 13 |
| full | 14 of 20 | 6 of 20 | 3 of 13 |

The migration difficulty each arm gave:

| Classifier | Model | LOW | MEDIUM | HIGH | UNKNOWN |
| :--- | :--- | ---: | ---: | ---: | ---: |
| basic | `gpt-4o-mini` | 0 | 20 | 0 | 0 |
| basic | `gpt-4o` | 0 | 5 | 13 | 2 |
| full | `gpt-4o-mini` | 0 | 17 | 2 | 1 |
| full | `gpt-4o` | 0 | 3 | 16 | 1 |

The two models agree on the difficulty of about a quarter of the findings. `gpt-4o-mini` says MEDIUM for nearly everything and `gpt-4o` says HIGH for most. The difficulty shown beside a stored classification therefore said more about which model the router chose than about the code. No arm gave LOW for any finding, the three in `Safe.sol` and the one in `SignatureChecker.sol` included, where the code already accepts a contract signer.

## The second run: a change that was tried and dropped

The first fix tried was to tell the model more. Every prompt was given a written definition of LOW, MEDIUM and HIGH, and the scanner's answer about the signer with the sentence that explains it. The settling rule above was in place as well. The run was made on 22 December 2026. 95 calls, $0.1254.

| Classifier | Model | Usage matches the label | Counting an accepted category | Calls | Cost |
| :--- | :--- | ---: | ---: | ---: | ---: |
| basic | `gpt-4o-mini` | 9 of 20 | 11 of 20 | 20 | $0.0030 |
| basic | `gpt-4o` | 6 of 20 | 8 of 20 | 20 | $0.0500 |
| full | `gpt-4o-mini` | 9 of 20 | 10 of 20 | 32 | $0.0056 |
| full | `gpt-4o` | 8 of 20 | 10 of 20 | 23 | $0.0668 |
| basic | as routed | 7 of 20 | 9 of 20 | | |
| full | as routed | 6 of 20 | 8 of 20 | | |

| Classifier | Same usage category | Same migration difficulty | Same difficulty where the model decides |
| :--- | ---: | ---: | ---: |
| basic | 11 of 20 | 10 of 20 | 3 of 13 |
| full | 9 of 20 | 11 of 20 | 4 of 13 |

Two things went wrong.

- **The usage category got much worse.** Full mode as routed fell from 16 of 20 to 6 of 20. For a line that is not a check of an account's signature, the scanner's sentence reads "Works on a key, a proof or a number passed to it. No account is recovered or asked." The models took that as the answer to the usage question. For the six P-256 findings and the RSA finding, which the labels name `AUTH_SIGNER_CHECK`, `gpt-4o-mini` answered `OTHER` and `gpt-4o` answered `ZK_PROOF_VERIFICATION` for all but one. Both answered `OTHER` for `ECDSA.sol` line 148.
- **The definition did not make the models agree.** Where the model decides the difficulty, the two models gave the same value for 4 of 13 findings in full mode. They had swapped sides: `gpt-4o` now said MEDIUM for all 13 and `gpt-4o-mini` said HIGH for all six P-256 findings. Full mode as routed matched the difficulty label, written from the same definition, for 3 of the 13, and 4 counting an accepted value. The definition draws a line between MEDIUM and HIGH that is clear for a check of an account's signature, which the scanner already settles, and not clear for anything else.

So the prompt changes were taken out again. The prompts are the ones the first run used, and a test holds that the model is not shown the scanner's answer about the signer. The rise in the "same migration difficulty" column, from 6 to 11 of 20 in full mode, comes from the 7 findings the scanner settles, and that part was kept.

## The third run: what the code does now

Made on 22 December 2026 with the same prompts as the first run and the settling rule. 97 calls, $0.1087.

| Classifier | Model | Usage matches the label | Counting an accepted category | Calls | Cost |
| :--- | :--- | ---: | ---: | ---: | ---: |
| basic | `gpt-4o-mini` | 17 of 20 | 17 of 20 | 20 | $0.0020 |
| basic | `gpt-4o` | 17 of 20 | 17 of 20 | 20 | $0.0351 |
| full | `gpt-4o-mini` | 16 of 20 | 16 of 20 | 26 | $0.0031 |
| full | `gpt-4o` | 18 of 20 | 20 of 20 | 31 | $0.0685 |
| basic | as routed | 17 of 20 | 17 of 20 | | |
| full | as routed | 16 of 20 | 18 of 20 | | |

Usage is back where the first run had it. Full mode as routed misses the same four labels. Basic mode with `gpt-4o-mini` matched 17 where the first run matched 18, with the same prompts: one answer changed from one run to the next.

| Classifier | Same usage category | Same migration difficulty | Same difficulty where the scanner settles it | Same difficulty where the model decides |
| :--- | ---: | ---: | ---: | ---: |
| basic | 18 of 20 | 8 of 20 | 7 of 7 | 1 of 13 |
| full | 14 of 20 | 11 of 20 | 7 of 7 | 4 of 13 |

| Classifier | Model | LOW | MEDIUM | HIGH | UNKNOWN |
| :--- | :--- | ---: | ---: | ---: | ---: |
| basic | `gpt-4o-mini` | 4 | 13 | 2 | 1 |
| basic | `gpt-4o` | 4 | 1 | 12 | 3 |
| full | `gpt-4o-mini` | 4 | 9 | 5 | 2 |
| full | `gpt-4o` | 4 | 0 | 14 | 2 |

What changed and what did not:

- The 7 findings the scanner settles have one difficulty in every arm. That is by construction, since no model takes part. The four findings where the code accepts a contract signer are LOW, which no arm of the first run said.
- For the other 13 the difficulty still depends on the model. In full mode the two models gave the same value for 4 of the 13. `gpt-4o` said HIGH for 12 of them and `gpt-4o-mini` said MEDIUM for 9. This is not fixed by this run. The site then showed these values as a model's estimate and said how often a second model shares it. A second rule, added later and described below, settles them.

## The stored classifications

The site publishes classifications of 45 findings in `website/data/classified_findings.json`. They were made on 12 December 2026, before this measurement: `gpt-4o-mini` answered 26 of the 45 and `gpt-4o` answered 19. As first published, every difficulty from `gpt-4o-mini` was MEDIUM and 13 of the 19 from `gpt-4o` were HIGH. The file no longer holds the model's difficulty for the findings the scanner settles.

The settling rule was applied to the stored file with `python -m llm.corpus_classifier --settle`, which makes no model call. By the signer answer alone the scanner settled 28 of the 45: 13 as HIGH, 8 as UNKNOWN and 7 as LOW. The other 17 kept the model's value: 10 HIGH and 7 MEDIUM. The split by model was still there: `gpt-4o` had answered 12 of the 17 and given HIGH for 10, and `gpt-4o-mini` had answered 5 and given MEDIUM for all 5.

With the second rule the scanner settles 45 of the 45: 17 as HIGH, 11 as UNKNOWN, 10 as MEDIUM and 7 as LOW. Each carries `difficulty_by: SCANNER` and the sentence of its row in one of the two tables. No published difficulty is a model's estimate. The usage category and the rationale of all 45 are as the model wrote them.

## A second rule: the kind of line where no signer is checked

After the third run the difficulty of 13 of the 20 golden findings, and of 17 of the 45 stored ones, was still whatever the routed model said, and two models agreed on 4 of the 13. All of them are lines the scanner answers `NOT_APPLICABLE` for. Since 27 December 2026 (issue #238) the kind of line settles those:

| Kind of line | Difficulty | Why |
| :--- | :--- | :--- |
| `P256` | MEDIUM | This line is P-256 signature verification or key recovery on values passed to it. P-256 is an elliptic curve, so a check built on it cannot be kept: the contract that relies on it has to check another scheme, and its key holders need new keys. No account's signature is traced to this line, so no account has to move. |
| `RSA` | MEDIUM | This line is RSA signature verification on values passed to it. The check cannot be kept: it has to be replaced by a check of another scheme, and the signers need new keys. No account's signature is traced to this line, so no account has to move. |
| `BN254_PRECOMPILE` | HIGH | This line is an operation on the BN254 curve, which pairing-based proof verifiers are built on. Such a verifier cannot be kept: it has to be replaced by a verifier for another proof system, and the prover outside this code changes with it. |
| `BLS12_PRECOMPILE` | HIGH | This line is an operation on the BLS12-381 curve, which BLS signatures and pairing-based proofs are built on. Code built on it cannot be kept as it is, and something outside it changes too: a proof system and its prover, or the signers' keys. |
| `ECRECOVER` | HIGH | This line uses ecrecover to multiply a secp256k1 point, as one step of a larger check. That check has to be replaced as a whole, together with the code off-chain that produces what it checks. |
| `MODEXP_PRECOMPILE` | UNKNOWN | This line is modular exponentiation, which a quantum computer does not break. Plain arithmetic needs no change, and an RSA check built on it has to be replaced. |

The table is `SETTLED_WITHOUT_SIGNER` in `src/schemas/audit_schema.py`. It is used only where the signer answer is `NOT_APPLICABLE`. A line of another kind with that answer, and a line answered `NOT_REACHED` or `NOT_ASSESSED`, is still left to the model. A scan of one file gives neither of those two answers and gives `NOT_APPLICABLE` only for the kinds in the table, so in practice the scanner now settles every finding of such a scan.

MEDIUM gets a meaning here that the scanner can stand behind: the check on this line has to be replaced and its key holders need new keys, and no account's signature is traced to the line, so no account has to move. HIGH is for a line where something outside the code changes with it: a prover, or the code off-chain that produces what is checked. `ECRECOVER` is in the table for one use only, the call with a zero hash that multiplies a point.

**Against the labels.** The labels of 22 December give each of the 13 a first value, and the rule gives that value for all 13: 7 MEDIUM, 5 HIGH and 1 UNKNOWN. This shows less than it seems to. The rule was written by the author of the labels, with the labels at hand, and its first draft had P-256 and RSA as HIGH and was changed to follow them. So 13 of 13 says the rule and the labels are one reading, and not that the reading is right. The labels of 9 of the 13 also accept a second value. They are left as they were written, since the stored runs are scored against them.

**Against what the models said.** Of the 17 stored difficulties that were a model's, the rule changed 10: 6 from HIGH to MEDIUM, 3 to UNKNOWN (2 from MEDIUM and 1 from HIGH) and 1 from MEDIUM to HIGH.

**The stored runs are scored as they were made.** `settled_by_scanner` splits a run by the rule the scanner had on the day of the run, so the three runs keep their 7 and 13. A run made from 27 December on is split by both rules. On the golden findings it would leave no difficulty for a model to decide, and its scores would say so.

**What the rule does not know.** It reads the kind of line and not the use.

- A BN254 precompile is HIGH whether the contract is a proof verifier or uses the curve for something else.
- A BLS12-381 precompile is HIGH whether it checks a proof or a BLS signature. The reason names both.
- Modular exponentiation is UNKNOWN even where the file shows the use. The square root in Chainlink's `VRF.sol` is plain arithmetic, and the rule still says it depends on the use.
- A P-256 line is MEDIUM for the contract that relies on it. Whether that contract is an account other contracts ask through ERC-1271, so that they need no change, is in other files.
- Full mode asked a second question when the model said UNKNOWN for one of these lines. It no longer does, since the value is not the model's.

## Limits

- 20 findings in 10 files is a small set, and 6 of the 20 are in one library. One answer is 5 points of any figure here.
- Several fixtures are stubs written to test the scanner. A stub gives a model little to read, which makes it a weak test of a classifier. The stored classifications are of real code and are not scored here.
- The labels are one model's reading, not blind, and unchecked. See above.
- The settling rules are rules the project chose. They are not measured against anything independent: the labels of the 7 findings the signer answer settles are the rule's own answers, and the rule by kind of line was written to agree with the labels of the other 13. Whether KEY_ONLY should read HIGH, or a P-256 check MEDIUM, is a judgement a reader may not share.
- Where the scanner settles the difficulty, the rationale and the guidance beside it are still the model's, written with the model's own difficulty in mind. The guidance can read as if the code has to change where the settled value is LOW.
- Each arm was run once per run. The endpoint is asked for temperature 0, which does not make its answers the same from one run to the next. The first and third runs use the same prompts. They differ by 1 usage answer, and by 3 of the difficulty answers a model decides.
- The rationale and the guidance a model writes are stored and were not marked.
- The price of a call is taken from the recorded prices in `src/llm/metered.py` and the token counts the endpoint reported. The three runs cost $0.3453 together.

## Running it

Print the scores of the stored runs. No call is made:

```bash
python evals/classification_accuracy.py
```

Make a new run. It needs both switches, it is metered, and it stops before a call that could pass the budget:

```bash
PQC_LIVE_LLM_EVAL=1 python evals/classification_accuracy.py --live \
    --output evals/classification/next_run.json --budget-usd 0.60
```

A prompt holds a fixture's source text and its path relative to the repository. A prompt that names the checkout's directory or the home directory is refused. A stored run is not overwritten.

Apply the settling rule to the stored classifications after the rule or the scanner changes. No call is made:

```bash
python -m llm.corpus_classifier --settle
```
