# Whether a classification is right

The scanner finds the lines. A model then says what each line is used for and how hard it would be to move it to a post-quantum scheme. `evals/live_eval.py` checks that the model's answer fits the schema and quotes the source. Nothing checked whether the answer was right, or whether it would have been the same from the other model. `evals/classification_accuracy.py` measures both on the 20 golden findings.

## Files

| File | What it holds |
| :--- | :--- |
| `../golden_dataset/expected_usage.json` | One hand label for each golden finding: the usage category, any category accepted beside it, and a reason. |
| `first_run.json` | Every answer of every arm of the first run, kept as it was written. No source is kept. |

## What is measured

There are two classifiers. Basic mode sends one prompt with the lines around the finding. Full mode lets the model ask for the enclosing function or the nearby declarations before it answers, and it is the mode the pipeline and the stored classifications on the site use. Nothing in the product uses basic mode. It is measured because the older evaluation runs it.

The router sends a finding to `gpt-4o` when it is a precompile call or has assembly near it, and to `gpt-4o-mini` otherwise. To tell the model from the finding, each classifier is run twice, once with each model answering all 20 findings. One classifier with one model is an arm, so a run has four arms.

From the stored answers the harness works out:

- **Usage category against the label**, for each arm. An answer matches when it names the label. For two findings the label accepts other categories too, and the second figure counts those.
- **The same as routed**: for each finding, the answer of the model the router would have chosen. Full mode as routed is what the product does.
- **Whether the two models agree**: on how many findings the two arms of a classifier give the same usage category, and the same migration difficulty. This needs no label.

Migration difficulty is not compared with a label. The project has no definition of LOW, MEDIUM and HIGH that a label could be written from.

## The labels

The 20 findings are in 10 fixture files. The labels name 10 as `AUTH_SIGNER_CHECK`, 3 as `MULTISIG_THRESHOLD`, 3 as `ZK_PROOF_VERIFICATION`, 3 as `OTHER` and 1 as `TOKEN_PERMIT`.

- The three findings in `Safe.sol` are in `checkNSignatures`, which checks one owner signature for each signature the threshold requires. The label is `MULTISIG_THRESHOLD`. A reader could argue for `AUTH_SIGNER_CHECK`, since each line checks one signer. The label takes the more specific category and does not accept the other.
- The two findings in `BLS12Verifier.sol` are in a stub that calls two BLS12-381 precompiles with empty call data. Nothing shows whether a signature or a proof is checked. The label is `OTHER`, and `AUTH_SIGNER_CHECK` and `ZK_PROOF_VERIFICATION` are accepted. These two findings cannot tell a good answer from a guess.
- The finding in `Modexp.sol` is a modular exponentiation in a function named `raise`. The label is `OTHER`.

The labels were written on 22 December 2026 by an AI model, the one that wrote this harness. They are not blind: it had read the answers of an earlier run of basic mode before it wrote them. Nobody else has checked them.

## The first run

Made on 22 December 2026 with the prompts as they then were. 98 calls, $0.1112 by the token counts the endpoint reported.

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

### The two models, on the same findings

| Classifier | Same usage category | Same migration difficulty |
| :--- | ---: | ---: |
| basic | 19 of 20 | 5 of 20 |
| full | 14 of 20 | 6 of 20 |

The migration difficulty each arm gave:

| Classifier | Model | LOW | MEDIUM | HIGH | UNKNOWN |
| :--- | :--- | ---: | ---: | ---: | ---: |
| basic | `gpt-4o-mini` | 0 | 20 | 0 | 0 |
| basic | `gpt-4o` | 0 | 5 | 13 | 2 |
| full | `gpt-4o-mini` | 0 | 17 | 2 | 1 |
| full | `gpt-4o` | 0 | 3 | 16 | 1 |

The two models agree on the difficulty of about a quarter of the findings. `gpt-4o-mini` says MEDIUM for nearly everything and `gpt-4o` says HIGH for most. The difficulty shown beside a stored classification therefore says more about which model the router chose than about the code. No arm gave LOW for any finding, the three in `Safe.sol` and the one in `SignatureChecker.sol` included, where the code already accepts a contract signer.

The stored classifications on the site show the same split. Of the 45, `gpt-4o-mini` answered 26 and gave MEDIUM for all of them, and `gpt-4o` answered 19 and gave HIGH for 13.

## Limits

- 20 findings in 10 files is a small set, and 6 of the 20 are in one library. One answer is 5 points of any figure here.
- Several fixtures are stubs written to test the scanner. A stub gives a model little to read, which makes it a weak test of a classifier. The stored classifications are of real code and are not scored here.
- The labels are one model's reading, not blind, and unchecked. See above.
- Each arm was run once. The endpoint is asked for temperature 0, which does not make its answers the same from one run to the next, so a figure could move by a finding or two on a second run. That was not measured.
- Only the usage category is scored. The rationale and the guidance a model writes are stored and were not marked.
- The price of a call is taken from the recorded prices in `src/llm/metered.py` and the token counts the endpoint reported.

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
