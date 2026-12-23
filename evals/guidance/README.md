# Migration guidance: what was measured

Full mode writes a short piece of migration guidance for every finding. Until issue #208 the
classification call wrote it. That call is not told what the scanner found, so it told
developers to change code the scanner had settled does not need changing. The guidance is now
written in a call of its own (`src/llm/guidance.py`), which is told the scanner's answer and
given sourced notes (`src/llm/notes/reference_notes.json`).

This folder holds the measurement that decided whether the new step replaced the old one.

## The measure

`expected_points.json` lists, for each of the 20 golden findings, the points good guidance
makes and the statements that would contradict the scanner or the text itself. There are 46
points in 8 groups. Each is a regular expression, matched without regard to case. The points
were written on 23 December 2026, before any call to the guidance step.

The new guidance replaces the old only if it makes more points, makes every point for at least
as many findings, is written for every finding, and contradicts nothing (`is_better` in
`evals/guidance_quality.py`).

Both kinds of guidance are scored for the same findings with the same usage labels: those of
the stored classification run `evals/classification/third_run.json`, full mode, as routed.

Print the scores of the stored runs. No call is made:

```bash
python evals/guidance_quality.py
```

## Results

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Classification call, as routed | 2 of 46 | 0 of 20 | 4 of 19 |
| Run 1, gpt-4o-mini | 33 of 46 | 12 of 20 | 9 of 19 |
| Run 1, gpt-4o | 38 of 46 | 13 of 20 | 6 of 19 |
| Run 2, gpt-4o-mini | 43 of 46 | 17 of 20 | 3 of 19 |
| Run 2, gpt-4o | 42 of 46 | 16 of 20 | 0 of 19 |
| Run 3, gpt-4o-mini | 40 of 46 | 15 of 20 | 0 of 19 |
| Run 3, gpt-4o | 41 of 46 | 16 of 20 | 0 of 19 |
| Run 4, gpt-4o-mini | 38 of 46 | 13 of 20 | 0 of 19 |
| Run 4, gpt-4o | 41 of 46 | 16 of 20 | 0 of 19 |

"Contradictions" counts findings, out of the 19 that have a check. Every run wrote guidance for
all 20 findings and needed no retry: 40 calls for 40 answers.

Run 4 is what ships. Guidance is written by the router's reasoning model (gpt-4o by default)
for every finding, whichever model classified the line, because the smaller model contradicted
itself in run 2 and scored lower in runs 3 and 4.

## What changed between runs, and why

The first run passed the measure as first written and was not shipped. Under the checks
written beforehand it contradicted nothing (0 of 10 checked findings). Read by hand, it was
wrong in ways those checks did not foresee: on proof verifiers, RSA, P-256 and modexp it opened
with "this code does not need to change" and then said the verifier must be replaced; the
smaller model advised "a more secure elliptic curve"; and texts used internal labels and spoke
of "the scanner".

Five of the checks for contradiction were added after the first run was read. They are marked
`added_after_first_run` in the points file, and every score is also printed under the checks
as first written. The 46 points themselves were not changed. Checks written after seeing the
answers are weaker evidence than checks written before, which is why they are marked.

- **Run 1 to run 2.** The prompt now states whether the code has to change, from the
  difficulty the scanner settled. Five notes were reworded. Two guardrails were added: no
  internal label, no mention of the scanner or the notes.
- **Run 2 to run 3.** One sentence of the prompt changed, for the findings where the scanner
  settles nothing: gpt-4o had hedged on P-256.
- **Run 3 to run 4.** No change to the prompt. After run 3 the step wrote guidance for the 52
  stored findings the site shows, and all 52 were read by hand. Three defects were found and
  fixed at their cause, and the measure was run again:
  - A Chainlink VRF line calls `ecrecover` with a zero hash to multiply a curve point. It was
    told to move to ERC-1271, which does not apply. A note for that case now replaces the
    signer notes (`note-ecrecover-point-multiplication`).
  - A library line whose callers the scanner cannot see opened with "This code does not have
    to change". Guidance that says the opposite of a settled difficulty, or states outright
    what the scanner says is not known, is now refused and asked for again
    (`against_the_scanner`).
  - Guidance for a token's own `permit` said to add ERC-1271 and left out that `v, r, s`
    cannot carry a signature of another length. Two notes now say so.

## What this does and does not show

- It is a keyword check. It shows that a text raises a point in one of the wordings foreseen.
  It cannot tell a true sentence from a false one that uses the same words. The VRF defect
  above is the proof: no check here would have caught it, and a reader did.
- One author wrote the points, the notes and the prompt. Nobody else has reviewed the points
  or read the guidance.
- 20 findings in 11 fixture files is a small set, and the prompt and notes were changed after
  seeing answers for those same findings. The scores are of a fitted system, not of unseen code.
- Each run is one sample from a model that does not answer the same way twice. Runs 3 and 4
  differ by two points for gpt-4o-mini with the same prompt.
- The usage label still comes from the classification call, and guidance written from a wrong
  label can be wrong. The prompt marks the label as a model's reading that can be wrong.
- The notes were checked against their sources on 23 December 2026. Several of those sources
  are drafts and will change.

## Cost

The four runs cost $0.2583 in 160 calls: $0.0607, $0.0656, $0.0661 and $0.0659. Writing the
guidance of the stored findings cost $0.2268 in 68 calls: 52 for the first pass, and 16 to
rewrite the texts the hand read and the note changes put out of date. Together, $0.4851.

## Run it again

A live run is metered, so it needs both switches and stops at a budget:

```bash
PQC_LIVE_LLM_GUIDANCE=1 python evals/guidance_quality.py --live --budget-usd 0.30 \
    --output evals/guidance/another_run.json
```

A test fails when a note or the prompt changes and the last stored run was not made again.
