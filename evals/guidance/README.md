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
| Run 6, gpt-4o-mini | 32 of 46 | 9 of 20 | 0 of 19 |
| Run 6, gpt-4o | 42 of 46 | 16 of 20 | 0 of 19 |
| Run 7, gpt-4o-mini | 39 of 46 | 15 of 20 | 0 of 19 |
| Run 7, gpt-4o | 40 of 46 | 14 of 20 | 0 of 19 |

"Contradictions" counts findings, out of the 19 that have a check. Every run wrote guidance for
all 20 findings. Runs 1 to 4 needed no retry: 40 calls for 40 answers. Run 6 asked twice for
one answer of each model: 42 calls for 40 answers. Run 7 asked twice for two answers of
gpt-4o-mini and for none of gpt-4o: 42 calls for 40 answers.

Runs 1 to 4 were made on 23 December 2026. Run 6 is the same measure made again on 27 December
2026 ([below](#run-6-the-measure-made-again-from-todays-prompts)), and run 7 again on 30
December 2026, from the prompts of today
([below](#run-7-the-measure-made-again-after-the-p-256-note-changed-twice)).
There is no run 5 in the table: `fifth_run.json` is the run that asked one call for the reason
and the guidance together, and its prompt did not ship.

Run 4 decided what ships. Guidance is written by the router's reasoning model (gpt-4o by
default) for every finding, whichever model classified the line, because the smaller model
contradicted itself in run 2 and scored lower in runs 3 and 4. It scored lower again in run 6.
In run 7 it scored one point lower by the count, and its P-256 texts say what their note rules
out.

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

## The reason: measured three times, not shipped

Above the guidance, each finding shows a reason: what the matched line does. The
classification call writes it, without being told which line was matched or what the scanner
found. Issues #218 and #222 tried to have a later call write it instead. It did not meet the
rule set for it, so the reasons on the site are still the classification call's.

`expected_reasons.json` lists, for each of the 20 golden findings, the call its reason must
name and the function the line is in, and for the six proof and number lines a statement it
must not make: that a signature is verified. It was committed before any call that asks for a
reason, it has not been changed since, and each run records its SHA-256.

The rule, fixed in issue #218 before the first run: the new reasons name more calls and place
more lines in the right function than the classification call's, place none in a wrong one,
say nothing they must not, and are written for every finding. If the guidance is written in
the same call, it must still make 40 of 46 points, every point for 15 findings, and contradict
nothing.

| Reasons | Call named | Right function | Wrong function | Must-not said | Written |
| --- | --- | --- | --- | --- | --- |
| Classification call, as routed | 15 of 20 | 18 | 1 | 0 of 6 | 20 |
| In the guidance call, gpt-4o-mini | 20 of 20 | 18 | 0 | 0 of 6 | 20 |
| In the guidance call, gpt-4o | 18 of 20 | 18 | 0 | 0 of 6 | 18 |
| In a call of its own, gpt-4o-mini | 20 of 20 | 20 | 0 | 6 of 6 | 20 |
| In a call of its own, gpt-4o | 20 of 20 | 20 | 0 | 5 of 6 | 20 |
| In a call of its own, changed prompt, gpt-4o-mini | 18 of 20 | 18 | 0 | 0 of 6 | 18 |
| In a call of its own, changed prompt, gpt-4o | 20 of 20 | 20 | 0 | 0 of 6 | 20 |

gpt-4o is the model that would write the reasons that ship, so the rule is on its rows.

- **In the guidance call** (`fifth_run.json`). One call was asked for both texts. gpt-4o, the
  model that writes the guidance that ships, had its reason refused three times for two
  findings for mentioning the scanner or the notes, so those two got neither text. Its guidance made
  36 of 46 points and every point for 12 findings. That is below the floor, so the reason was
  moved out and the guidance prompt was put back byte for byte.
- **In a call of its own** (`reason_run.json`, `src/llm/reason.py`). gpt-4o named the call and
  the right function for all 20. It failed on the must-not check for 5 of the 6 lines.
- **In a call of its own, changed prompt** (`second_reason_run.json`, issue #222). gpt-4o met
  every score, and failed the reading by hand that its rule also asked for.

### The second run, read by hand

Read by hand, none of those five says a signature is verified. Each denies it: "without
checking an account's signature". The pattern cannot tell a denial from a claim, which is a
flaw in the check and not in the texts. It was written before the run and is left as it was.

The same reading found a real defect that no check counts. The prompt states as fact that such
a line checks no account's signature, and gpt-4o repeated it at the end of 10 of its 20
reasons, as in "to perform a cryptographic operation, likely for the verification of a proof,
without checking an account's signature". For two lines it said little more than that a call is
made. A reader gains nothing from that tail.

The issue allowed one more measurement after the first, and no third. So nothing was switched
on: full mode and the stored answers are as they were.

### The third measurement

Issue #218 allowed no third measurement. The repository owner approved one afterwards, and
issue #222 gave it a rule of its own before the run. It has three parts:

1. The rule above, with the expected reasons and the must-not pattern unchanged. A denial
   still counts against the run.
2. Every reason is accepted by the step's checks as changed below.
3. All 20 reasons are read by hand, and a reason that states something false about its line
   fails the rule, whatever the scores.

Two things were changed first, and committed before any call:

- **The denial.** Where a line checks no account's signature, the prompt says the reader is
  already shown that, and `check_reason` refuses a reason that says it again. The pattern was
  written after seeing the second run and finds the 10 reasons a reader found there.
- **The kind of cryptography.** For the 13 lines of five kinds that the scanner's other lines
  do not name (BN254, BLS12-381 and modular exponentiation precompiles, P-256, RSA), the
  prompt states the kind and `check_reason` refuses a reason that does not name it.

gpt-4o then met every score: 20 calls named, 20 lines in the right function, none in a wrong
one, 0 of 6 on the must-not check, and all 20 accepted at the first attempt. No reason carries
the denial, and all 13 name their kind: "the line calls address 0x06 to perform a point
addition on the BN254 curve" where the run before had "to perform a cryptographic operation".
gpt-4o-mini had two reasons refused three times each for the denial.

Read by hand, it fails part 3. Four of the 20 matched lines are function headers (`P256.sol`
lines 61, 72, 102 and 126). For each of the four gpt-4o wrote that the line calls what the
line defines, as in "In the function verifyNative, the line calls _tryVerifyNative", for a
line that is the header of `verifyNative` and makes no call. The run before said "the line
defines" for all four. Two more reasons are loose and not false. One credits the `ecrecover`
line of `ECDSA.sol` with making the signature "not malleable", which the check three lines
above it does. One says a P-256 signature check verifies "a cryptographic proof". The other 14
read as accurate, and two of those are short to the point of saying little.

So the rule was not met and nothing was switched on. No fourth measurement is made without
asking.

What the three runs show together: each change removed the defect it was aimed at, and each
reading by hand found one that no check counted. The scores were at their ceiling by the
second run, so they no longer tell a better step from a worse one. Whether a line is a call or
a definition is something the scanner can settle without a model, as it settles the function
and the kind, and it is the next thing a check could hold a reason to.

### The reasons the site shows

What the checks written for this are still good for: `check_reason` runs over the stored
reasons without a call. Of the 65 reasons the site shows, it refused 25 as the checks stood
then. 17 do not name what the scanner matched, 7 place the line in a function that starts
below it, and 1 says a signature is verified where the scanner found a point multiplication.
With the two checks added since, it refuses 35: 10 more do not say what kind of cryptography
the line uses, which makes a reason vague and not wrong.

Two of the checks find a statement that is false: the function that starts below the line,
and the signature that is not checked. Issue #224 read each of the 8 reasons they refuse
against its file before acting on them. 7 are false. 1 is true: `WebAuthn.sol` line 142 is in
a function `verify` whose header is above the quoted source, and an overload of the same name
starts below the line. `check_reason` reads the quoted source alone and still refuses that
one. `false_statements` is given the whole file, takes the function the line is in from the
scanner's own parser, and does not.

For the 7, the site shows the scanner's note on the line in place of the model's sentence, and
says that it does: 6 on the Findings page, and on the Auditor page the same line as one of
the 6. No model takes part. The model's sentence stays in the stored file with what the check
found. The other reasons the checks refuse are not shown to be false and are left as they are.

```bash
python -m llm.stored_reasons            # which stored reasons are marked, and which are out of date
python -m llm.stored_reasons --write    # write the marks
```

Print the scores of the stored runs. No call is made:

```bash
python evals/reason_quality.py
```

The three runs cost $0.1992 in 137 calls: $0.099612, $0.049750 and $0.049822.

## Key-only checks: guidance written from what the scanner read

Since issue #226 the scanner says, for a key-only check, whether the code names the signer it
expects and whether the function can carry a longer signature. Until issue #228 the guidance
step was not told, and the stored guidance contradicted the scanner's own row on the page.
Guidance for Chainlink `OCR2Base.sol:328` said to use ERC-1271 or SignatureChecker in the
verification loop. Both need the signer's address before they check, and that code has none.
Guidance for the sample `ERC20Permit.sol:15` said a new function that takes the signature as
bytes is needed, and the function takes bytes.

The prompt now holds the scanner's note for the check, and two notes are shown only where the
scanner read their case (`note-key-check-signer-from-signature`, `note-key-check-fixed-values`).

`key_check_points.json` lists the points good guidance makes for each of the 9 published
findings that have a note from the scanner, and the statements that would contradict it: 16
points, and a check for contradiction on 3 findings. It was written on 26 December 2026, before
any call that was told what the scanner read. `key_check_before.json` keeps the 9 texts as they
were. Nothing in either file was changed after the run. Three samples added to the Auditor page
later (issue #232) are copies of tracked files. Their findings are three of these 9 shown a
second time, with the same guidance, and are scored once.

```bash
python evals/key_check_guidance.py
```

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Before | 7 of 16 | 1 of 9 | 1 of 3 |
| After | 11 of 16 | 4 of 9 | 0 of 3 |

One run with gpt-4o on 26 December 2026: 9 calls for 9 answers, $0.0350. No answer was refused.

All 9 texts were read against their source. None states something false. What the reading
found, which the table does not show:

- **Where the gain is.** The scanner read 3 checks whose signer is known only from the
  signature. All 3 texts now say the signer has to be given. The OCR2Base text says the
  function must take the signer's address or index and the signature as bytes, and that
  callers and signing tools change with it. That is the text that contradicted the page.
- **One point is counted that a reader would not give.** The Chainlink `Verifier.sol:259` text
  says the function "should be modified to first identify the signer before checking". The
  pattern counts it. It does not say that the call has to carry the signer, and the code
  already identifies a signer by recovering one. Read strictly, the score is 10 of 16.
- **The point still missed.** (One of the five texts has named its signer since issue #236,
  below.) In 5 findings the code names the signer it expects (`owner`,
  `_validator`, `request.attester`, `request.revoker`, `req.from`), and the prompt says so.
  None of the five texts names it. Four of them say what they said before: use
  SignatureChecker. That advice is right for those four, since the address to ask is there,
  but a reader is not told which address.
- **A sentence that is not needed.** The sample `ERC20Permit.sol:15` text no longer says a new
  function is needed. It says to "ensure the function can handle signatures as bytes", which
  the function does.
- **A function the text does not place.** thirdweb `Account.sol:76` is the account's own
  ERC-1271 answer. Its text says to use SignatureChecker or ERC-1271 and to have the signature
  include the signer's address. The second half is the right way for a function whose
  parameters ERC-1271 fixes. The text does not say that this function is the one other
  contracts ask.

The limits below apply here too, and one more: this is one run of 9 findings, and the scanner
read a note for 8 of the 11 key-only findings in the tracked sources.

## Four notes corrected: the earlier ERC-1271 form and ERC-7597

Issue #234 corrected four of the notes the step writes from. Both faults were found by
reading pinned sources, not by a check:

- **`note-erc1271-general`** gave only the call the standard defines:
  `isValidSignature(hash, signature)`, answered with `0x1626ba7e`. Safe 1.4.1, which the
  tracked sources pin, calls an earlier form that passes the signed data as bytes and accepts
  `0x20c13b0b`. Safe 1.5.0 calls the form the standard defines. A signer contract written only
  to that form is not accepted by Safe 1.4.1. The note now gives both forms and says a signer
  contract has to answer the form its caller makes.
- **The three permit notes** said a token needs a permit that takes the signature as bytes
  and that ERC-2612 defines none. They did not say that ERC-7597, a draft, defines one.

`note_fix_points.json` lists the points better guidance would make for the published findings
shown a changed note: 11 points for 6 findings, and a check for contradiction on 5. A seventh
finding is shown the ERC-1271 note, `SignatureChecker.sol:43`. It calls the form the standard
defines, so nothing new was expected of its text and it has no points. `note_fix_before.json`
keeps all 7 texts as they were. Both files were committed on 27 December 2026, before the notes
changed and before any call. The points were not changed afterwards.

The rule, set in the issue before any call: the rewritten guidance ships only if it makes more
of these points than before, contradicts nothing, does not score lower on the key-only measure
above, and a reading of every rewritten text against its source finds no false statement.

```bash
python evals/key_check_guidance.py --measure notes
```

| Guidance | Points made | Every point made | Contradictions | Key-only measure |
| --- | --- | --- | --- | --- |
| Before | 0 of 11 | 0 of 6 | 0 of 5 | 11 of 16, 0 of 3 contradicted |
| First run | 5 of 11 | 0 of 6 | 0 of 5 | 11 of 16, 1 of 3 contradicted |
| Second run | 6 of 11 | 3 of 6 | 0 of 5 | 11 of 16, 0 of 3 contradicted |

**The first run failed the rule.** All five permit texts named ERC-7597, and none said it is a
draft. The text for the sample `ERC20Permit.sol:15` said to consider "a new permit function that
takes the signature as bytes", and that function takes bytes: the contradiction issue #228 had
removed. The cause was in the note, not in the model. It said of every token permit that "the
function takes the signature as v, r and s", which is false for that sample, and the new
sentence on ERC-7597 gave the false statement more weight.

The two notes on a token's own permit were changed to say what follows for each form: a permit
that takes `v, r, s` needs a new function, and one that already takes bytes needs only its
check changed. "Draft" was put beside the name of the standard. That was committed with the
statement that one more run would be made, judged by the same rule and the same points, and no
third. The second run rewrote the five permit texts and met the rule.

All 7 texts were read against their source. None states something false. What the reading
found, which the table does not show:

- **Three of the five permit texts name the draft.** `ERC20.sol:448` and the two lines of
  `SafeTransferLib.sol` say the bytes form of permit is "defined in the draft ERC-7597".
- **One text named it in the first run and not in the second.** `ERC20Permit.sol:61` now says
  the function must take the signature as bytes "or a new function should be added for this
  purpose", which is true and names no standard. The model does not answer the same way
  twice, and the rule does not ask every point of every text.
- **The sample that takes bytes is no longer told to add a function.** It is told to change
  the check, which is what it needs. It does not name ERC-7597, and its permit is not of the
  shape that standard defines.
- **The Safe text does not say which form the call makes.** The fact is in the note and the
  model did not use it. The one point for `Safe.sol:315` is missed in both runs. Which form a
  call makes can be read from the type of its first argument, which the scanner does not read.
  Until it does, the page does not tell a reader of Safe 1.4.1 that a signer contract has to
  answer the earlier form.
- **`SignatureChecker.sol:43` says what it said before**, in other words.

So the notes are right where they were wrong or silent, and three texts are better for it. The
gain is small. The limits below apply here too: one author, a keyword check, and a note that
was reworded after answers to it were seen.

Two runs with gpt-4o on 27 December 2026: 12 calls for 12 answers, $0.0471 ($0.0272 for 7
texts, then $0.0199 for 5). No answer was refused.

One of the 20 golden findings, `Safe.sol:315`, is shown the ERC-1271 note, so run 4 above was
not written from the prompt that finding has today. Run 6 was. The other findings shown a
changed note are not among the 20.

## The check the scanner rewrote, given to the step

Since issue #230 the scanner writes, for a key-only check that names its signer and takes the
signature as bytes, the check rewritten to ask that signer, in the code's own names. The page
shows it in a row of its own. Until issue #236 the guidance step was not told, and the text
under the row stayed generic: "update the signature verification to use OpenZeppelin's
SignatureChecker". Two tracked findings have such a call, `ValidatorAnnounce.sol:74` and
`Forwarder.sol:47`.

The prompt of a finding that has a call now states it, and asks for it to be given exactly. A
finding without one has the prompt it had, byte for byte. The call is the scanner's, so the
step may not garble it: guidance that writes an `isValidSignatureNow(...)` call other than the
scanner's is refused and asked for again (`garbled_call` in `src/llm/guidance.py`). Guidance
that names the library and writes no call is accepted.

`key_call_points.json` holds 3 points for the two findings, written on 27 December 2026 before
the prompt changed: each text holds the scanner's call exactly, and the `Forwarder.sol` text
says that `digest` stands for the hash the code computes now. That name is the scanner's
stand-in, since the code builds the hash inside the recovery. `key_call_before.json` keeps the
two texts. The rule, set in the issue: the rewritten guidance ships only if it makes more
points than before on these and on the key-only measure above, contradicts nothing, and a
reading of both texts finds no false statement.

```bash
python evals/key_check_guidance.py --measure key-call
```

| Guidance | Points made | Every point made | Contradictions | Key-only measure |
| --- | --- | --- | --- | --- |
| Before | 0 of 3 | 0 of 2 | 0 of 2 | 11 of 16, every point for 4 of 9 |
| First run | 1 of 3 | 0 of 2 | 0 of 2 | 12 of 16, every point for 5 of 9 |
| Second run | 2 of 3 | 1 of 2 | 0 of 2 | 12 of 16, every point for 5 of 9 |

**The first run met the scores and was not left as it was.** The `Forwarder.sol` text gave the
call, `SignatureChecker.isValidSignatureNow(req.from, digest, signature)`, and stopped there.
No name `digest` is in that code. The scanner's own sentence goes on to say what it stands
for, and the text left that out. That is the point written beforehand, and a reader following
the text would have looked for a variable that does not exist. So the check was extended:
where the scanner's call holds a stand-in name, guidance that writes the call has to carry the
scanner's clause with it. That was committed with the statement that one more run would
follow under the same rule and points, and no third. The second run rewrote that one text. Its
first answer was refused by the new check and the second was accepted.

Both texts were read against their source. Neither states something false.

- **`Forwarder.sol:47` now gives the call a reader can act on**: replace the recovery with
  `SignatureChecker.isValidSignatureNow(req.from, digest, signature)`, "where digest stands for
  the hash the recovery is given now". It names `req.from`, the signer the code expects, which
  is the point of the key-only measure that no text made before.
- **`ValidatorAnnounce.sol:74` does not give the call.** It says to use
  "SignatureChecker.isValidSignatureNow with the existing parameters", which is true and is
  less than it was given. The prompt asks for the call and no check requires it. So one of
  the two texts is specific and the other points at the row above it. Its point here and its
  point for naming `_validator` are both missed.
- **Neither text says what the scanner's sentence does not settle**: that `recover` is
  matched by name, and that a function which reverted on a malformed signature now returns
  `false`. The README lists those beside the row.

Two findings is too few to say how often the model gives the call when asked. What the change
makes certain is narrower: where a text writes the call, it is the scanner's.

Two runs with gpt-4o on 27 December 2026: 4 calls for 3 answers, $0.0157 ($0.0077 for 2
texts, then $0.0081 for 1 text in 2 calls).

None of the 20 golden findings has a call, so this change put none of them out of date.

## A line that checks no signer: the difficulty settled by a rule

Until issue #238 the scanner settled a migration difficulty only from its answer about the
signer. A line that checks no account's signature has no such answer: P-256 or RSA
verification on values passed to it, a pairing precompile, modular exponentiation, `ecrecover`
used to multiply a point. For those the published difficulty was a model's estimate, marked as
one, and two models gave the same estimate for 4 of 13 such golden findings
([the measurement](../classification/README.md)). The scanner now settles these by the kind of
line, and that rule and its limits are written up there.

The guidance step is told what the scanner settles, so the prompt of each such finding
changed: where it said the scanner does not say whether the code has to change, it now gives
the rule's answer and its reason. 21 stored texts went out of date, 17 on the Findings page
and 4 for samples of the Auditor page. This change is to the label and not to the guidance, so
no gain was looked for. The rule, set in the issue and committed with the points before any
call: the rewritten texts ship only if they make no fewer points than before, contradict
nothing, and a reading of each against its source finds no false statement. One run was to be
made. Had it failed, the prompt of these lines would have gone back to what it was and the
label rule would have shipped alone.

`difficulty_rule_points.json` holds 42 points for the 21 findings. For the 13 that are golden
findings they are the points of the measure above, copied. `difficulty_rule_before.json` keeps
the 21 texts.

```bash
python evals/key_check_guidance.py --measure difficulty-rule
```

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Before | 39 of 42 | 19 of 21 | 0 of 21 |
| After | 40 of 42 | 19 of 21 | 0 of 21 |

The rule is met. The one point gained is on `BLS12Verifier.sol:6`, whose text now says that
the replacement depends on what the call is for. The scores of the three measures above are
as they were.

The table and the reading below are of the texts as that run left them. Issues #242 and #244
have since rewritten the 10 P-256 texts among the 21. By these points the published texts made
35 of 42 after the first and make 39 of 42 now, with every point for 18 of the 21 where the
texts before made it for 19, so the command prints "now is worse"
([what the first rewrite gained and lost](#the-p-256-note-names-the-schemes-to-move-to),
[what the second won back](#one-sentence-of-the-p-256-note-says-who-changes-and-to-which-scheme)).

All 21 texts were read against their sources. Every function and line they name is in the
source, and none says something the source contradicts.

- **The texts are about as good as before, and no better.** 17 open "Yes, this code has to
  change" and the 4 on modular exponentiation say it does not if the result is plain
  arithmetic and does if it is an RSA check. The texts before said the same in other words,
  from the notes alone.
- **More of them end by handing the question back.** 13 of the 21 close with a sentence such
  as "Determine a suitable quantum-resistant scheme to replace P-256", against 8 before. That
  is true and tells a reader nothing. The notes name no scheme for a P-256 check, so the step
  may not name one.
- **Three texts lost a true sentence.** 5 of the texts before said that the contracts calling
  the account do not need to change, and 2 do now. No point is written for it.
- **The two `BLS12Verifier.sol` texts still assume a proof.** They say to move to another
  proof system. The sample shows two bare precompile calls, and the curve is used for BLS
  signatures as much as for proofs. The point for naming both cases is missed in both texts,
  as it was before, where one text said outright that the line verifies a proof.
- **`VRF.sol:160` is left open where the source answers it.** The line is the square root of
  Chainlink's VRF, which is plain arithmetic. The text says to find out what the result is
  used for. The rule knows the kind of line and not its use, and the step followed the rule.

One run with gpt-4o on 27 December 2026: 22 calls for 21 answers, $0.0669. One answer was
refused and asked for again.

The 13 golden findings of this kind are now written from another prompt than run 4 was, as
two more have been since issues #228 and #234. Run 4 is from today's prompt for 5 of the 20
findings. Its 41 of 46 is a score
of the step as it was on 23 December. On the 13, with the same points, the stored texts made
23 of 26 before this change and make 24 of 26 now.

## Run 6: the measure made again from today's prompts

Issues #228, #234 and #238 changed the prompt for 15 of the 20 golden findings. Each change was
measured on the published findings it touched, and none on the golden set as a whole, so the
score shown for the step was of the step as it was four days before. Run 6 (issue #240) is the
measure of the first section made again: the same 20 findings, the same usage labels, the same
46 points and checks, both models. No prompt, note or check was changed for it. It was fixed
beforehand that the run is made once and reported whatever it scores.

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Run 4, gpt-4o, 23 December | 41 of 46 | 16 of 20 | 0 of 19 |
| Run 6, gpt-4o, 27 December | 42 of 46 | 16 of 20 | 0 of 19 |
| Run 4, gpt-4o-mini, 23 December | 38 of 46 | 13 of 20 | 0 of 19 |
| Run 6, gpt-4o-mini, 27 December | 32 of 46 | 9 of 20 | 0 of 19 |

**The model that ships, gpt-4o.** One point more than run 4, which is less than two runs of
one prompt differ by. What the run shows is that the three changes did not lower the score on
the golden set and that no check for contradiction fired. It does not show that the guidance
got better. Three findings changed their count: `BLS12Verifier.sol:6` went from 0 of 2 to 1
and `SignatureChecker.sol:20` from 2 of 3 to 3, and `Safe.sol:329` went from 3 of 3 to 2. The
four points missed are two points twice: neither `BLS12Verifier.sol` text names both uses of
the curve, a proof and a signature, and neither `ecrecover` text of `Safe.sol` names ERC-1271.

**The smaller model, gpt-4o-mini.** Six points fewer than run 4, on six findings: both
`BLS12Verifier.sol` texts and four of the six `P256.sol` texts. It does not write the guidance
that ships. Those four P-256 texts now speak of "the contract that calls" the function, or
"the calling contract", where they said "the account contract", and the point looks for the
word. Its P-256 texts are also worse in substance, in ways no check caught. Two
(`P256.sol:72` and `P256.sol:95`) say the library function "must be updated to use a different
signature verification scheme", which the note they were shown says cannot be done. Two others
(`P256.sol:102` and `P256.sol:126`) say the contract that calls the function "does not need to
change", where the note says that contract is what has to change. No check for contradiction
fired on any of the four. Only the texts of the model that ships were read in full.

**The 20 texts of gpt-4o, read against their sources.** Every function named is the one the
line is in or calls, and each precompile is given its right operation. No statement is
contradicted by a source or by a note the text was shown. What the reading found short of
that:

- **No P-256 text names a scheme to move to, and 4 of the 6 end by handing the question back**
  ("Determine a suitable quantum-resistant scheme"), where 1 of the 6 did in run 4. The cause
  is a note and not the model: the step refuses a scheme its notes do not name, the P-256 note
  named none, and the RSA note names two, which the RSA text repeats. The P-256 note has named
  the two since issue #242 ([below](#the-p-256-note-names-the-schemes-to-move-to)).
- **Both `BLS12Verifier.sol` texts still say to move to another proof system** and then say to
  find out the use. The source shows two bare precompile calls, and the note they were shown
  gives both uses.
- **`Safe.sol:325` says to "implement signature verification within the contract code"**
  without saying whose. It follows "This code does not have to change", and it means the
  account contract a signer moves to. Neither `ecrecover` text of `Safe.sol` says how the
  Safe asks such a contract, which the text for line 315 does.
- **`CompatibilityFallbackHandler.sol:9` is word for word the text of run 4.** It says to
  validate through ERC-1271 and does not notice that the function is itself the ERC-1271
  check of an account, so it does not say whom the function would ask.
- **`P256.sol:61` opens with "Yes, this code has to change"** and ends by saying the function
  "should be reviewed and potentially replaced". Run 4's text did the same.
- **Three texts speak of a precompile's address as the line's** ("The line at 0x0b").

Of the 20 texts, 1 is the same as in run 4 and 19 are worded anew, which is what a model
that does not answer the same way twice does with a prompt that changed for 15 of them.

One run on 27 December 2026: 42 calls for 40 answers, $0.0699 ($0.0662 for gpt-4o and $0.0037
for gpt-4o-mini). One answer of each model was refused and asked for again.

## The P-256 note names the schemes to move to

The reading of run 6 found that no P-256 text named a scheme to move to: `note-p256-general`
named none, and the step refuses a scheme its notes do not name. Issue #242 added two
statements to that note, both of which other notes already make. The standardised schemes are
ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). And no precompile for a post-quantum signature is
live on Ethereum mainnet (EIP-8051, for ML-DSA, is a draft), so the account contract verifies
the new scheme in its own code. The six pages the note cites were read again on 27 December
2026.

10 published texts are shown the note, all on the Findings page. 6 samples of the Auditor
page show the OpenZeppelin texts over again. `p256_scheme_points.json` holds 40 points for the
10: the two points of the golden measure for a P-256 line, copied, and two for what the note
gained. It has four checks for contradiction: the golden one, and three for what the new
statements could be turned into (a precompile to call, EIP-8051 as live, ML-DSA as a draft).
`p256_scheme_before.json` keeps the 10 texts. The rule, set in the issue and committed with
the points before any call: the rewritten texts ship only if they make more points than
before, make every point for no fewer findings, contradict nothing, and a reading of each
against its source and the note finds no false statement. If the first run fails that, the
cause is fixed and one more run is made.

```bash
python evals/key_check_guidance.py --measure p256-scheme
```

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Before | 20 of 40 | 0 of 10 | 0 of 10 |
| After the first run | 35 of 40 | 6 of 10 | 0 of 10 |
| After the second run | 35 of 40 | 6 of 10 | 0 of 10 |

**The first run met the scores and failed the reading.** Two Solady texts named a function
wrongly, and `p256_scheme_first_run.json` keeps both. `P256.sol:62` is quoted from inside a
declaration, so the source shows no name, and the text called the function 'internal view
returns (bool isValid)'. `P256.sol:126` is in `hasPrecompile`, and the text said that the
function below it, `hasPrecompileOrVerifier`, "should be updated". The cause is that the step
had no check on the function a text names, where the reason step had one. That reading is now
in `src/llm/line_functions.py` and both steps use it, with a second check for a quoted
"function" that is not a function's name. No prompt changed. Run over the 68 published texts,
the two checks refuse those two and no other. The second run rewrote the two.

**What the texts gained.** All 10 name ML-DSA or SLH-DSA, where none did. All 10 say the new
scheme is verified in contract code because no precompile for it is live, where none did. None
ends with "Determine a suitable quantum-resistant scheme", where 6 did.

**What they lost, and what the reading of the 10 found.**

- **Five of the older points.** Before, all 10 said that it is the account contract that
  changes and that its key holders need new keys. Now 7 name the account or the verifier and 8
  the keys. The OpenZeppelin text for `P256.sol:61` says neither. Those for `P256.sol:63` and
  `WebAuthn.sol:142` say "the contract code" without saying whose. The Solady text for
  `P256.sol:62` leaves out the keys. The texts are two or three sentences, and what the note
  gained took the room. Scored by the 42 points of the difficulty rule above, which hold the
  older points alone, the published texts went from 40 to 35, and that command printed "now
  is worse".
- **One text of the second run says what the note rules out.** The Solady text for
  `P256.sol:62` says the function "must be updated to verify a post-quantum signature scheme",
  and the note says a P-256 verifier cannot be turned into a verifier for another scheme. By
  the letter of the rule this text fails the reading. It was shipped all the same, which is a
  departure from the rule: the text it replaces said the same ("must be updated to check
  another scheme"), so the run did not bring the statement in, and a third run was not made
  because the rule allowed one more. No check refuses the statement.
- **No text says that the contracts calling the account do not change.** 2 of the 10 did.
- **No text says what a passkey holder's device has to support.** The note does not say it:
  the WebAuthn specification was not read far enough to support a statement, so none was
  added. `WebAuthn.sol:142` tells the reader to have key holders "generate new keys compatible
  with the chosen post-quantum scheme" and not whether a passkey can.
- **Two wordings a reader would stop at.** The text for `P256.sol:63` still speaks of "the
  'verifySolidity' function on line 63", where line 63 calls it from `verify`. The Solady text
  for `P256.sol:126` says that `hasPrecompile` "is involved in this process".

Two runs with gpt-4o on 27 December 2026: 13 calls for 12 answers, $0.0489 ($0.0370 for 10
texts, then $0.0118 for 2, each rounded down from $0.037032 and $0.011825). One answer of the
second run was refused and asked for again.

The 6 golden P-256 findings are now shown another note than run 6 was. Run 6 is from today's
prompt for 14 of the 20 findings.

The texts this section reads are the ones its two runs left. `p256_account_before.json` keeps
them, and the next section rewrote them.

## One sentence of the P-256 note says who changes and to which scheme

The section above ends with what the 10 texts lost. The note said who changes and that the
keys are new in one sentence, and named the schemes and where they are verified in two later
ones. A text is two or three sentences, and the later ones took the room. Issue #244 reworded
the note and stated nothing new in it:

- One sentence now says all of it: "What has to change is the account contract that calls it:
  it has to verify a standardised post-quantum scheme, such as ML-DSA (FIPS 204) or SLH-DSA
  (FIPS 205), and its key holders need new keys."
- The sentence on where the new scheme is verified has the account contract as its subject.
- The sentence that a P-256 verifier cannot be turned into a verifier for another scheme goes
  on: "so it is not the verifier that is updated". That is for the one text that said the
  function "must be updated to verify a post-quantum signature scheme".

No source was added or dropped and no page was read again, so the note keeps the day its
pages were last read, 27 December 2026. Nothing in the prompt or in the step's checks changed.

The points are those of the section above, `p256_scheme_points.json`, without change.
`p256_account_before.json` keeps the 10 texts, committed with the reworded note before any
call. The rule, set in the issue: the rewritten texts ship only if they make more points than
before, make every point for no fewer findings, contradict nothing, and a reading of each
against its source and the note finds no false statement. A text that tells the reader to
update the P-256 verifier itself to verify the new scheme counts as one. If the first run
fails that, the cause is fixed and one more run is made, and if the second fails too, nothing
ships.

```bash
python evals/key_check_guidance.py --measure p256-account
```

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Before | 35 of 40 | 6 of 10 | 0 of 10 |
| After | 39 of 40 | 9 of 10 | 0 of 10 |

One run was made, and it met the rule.

**What the texts won back.** All 10 name the account contract, where 7 named the account or
the verifier. 9 say that the key holders need new keys, where 8 did. All 10 still name ML-DSA
or SLH-DSA and say where it is verified. The Solady text for `P256.sol:62` no longer says that
the function must be updated: it says that "the account contract that calls this function
must be updated". One text, for the Solady `P256.sol:126`, says that "contracts calling this
account do not need changes", where none did.

**What they did not, and what the reading of the 10 found.**

- **`WebAuthn.sol:142` gained the account and lost the keys.** It is the one text short of a
  point. It still says that "the P256.verifySignature function must be replaced with a
  verification of a post-quantum scheme", where line 142 is a call of that function from the
  WebAuthn library, and it places the new verification "in the account contract's code". By
  the 42 points of the difficulty rule above the published texts make 39, with every point for
  18 of the 21 where the texts before that rule made it for 19. The finding short of one is
  this one, so that command still prints "now is worse".
- **One text says a line "must be updated", which the note now says of the account alone.**
  The OpenZeppelin text for `P256.sol:95` opens: "The line at address 0x100, which performs
  P-256 signature verification, must be updated". 0x100 is the address of the precompile and
  not of the line. The text goes on to say that it is the account contract that is modified to
  verify the new scheme, so it does not tell the reader to make the verifier verify one, and
  by the terms of the rule it passes. A stricter reader could fail it. It also speaks of "the
  account contract that calls the function _tryVerifyNative", and that function is private: an
  account reaches it through `verify` or `verifyNative`.
- **Every text opens "Yes, this code has to change", and 9 then say that what is updated is
  the account contract.** The opening is the scanner's answer for a P-256 line, which the
  prompt states as fact. For a line inside a verifier library the two sit badly together: the
  library is not what gets rewritten. The cause is in how that answer is worded for such a
  line and not in the note, and it was not changed here.
- **The texts are closer to the note and to each other.** 5 of the 10 hold the same sentence
  from "must be updated to verify a post-quantum scheme like ML-DSA or SLH-DSA, and key
  holders need new keys", and 4 end with the same sentence on where it is verified. They say
  what the note says about any P-256 line and little about the line each one is for.
- **Two wordings a reader would stop at are still there.** The text for `P256.sol:63` speaks
  of "the function 'verifySolidity' on line 63", where line 63 calls it from `verify`. The
  Solady text for `P256.sol:126` speaks of "the line at 0x100".
- **No text says what a passkey holder's device has to support**, as before.

One run with gpt-4o on 30 December 2026: 10 calls for 10 answers, $0.0376, rounded from
$0.037597. No answer was refused.

Run 6 is still from today's prompt for 14 of the 20 findings: the 6 golden P-256 findings are
shown a note it was not.

## Run 7: the measure made again after the P-256 note changed twice

Issues #242 and #244 changed the note that 6 of the 20 golden findings are shown. Both were
measured on the 10 published P-256 findings and neither on the golden set, so run 6 was from
today's prompt for 14 of the 20. Run 7 (issue #246) is the same measure made again: the same
20 findings, usage labels, 46 points and checks, both models. No prompt, note or check was
changed for it. It was fixed beforehand that the run is made once and reported whatever it
scores, and that a false statement found by the reading is reported and fixed in another
issue.

| Guidance | Points made | Every point made | Contradictions |
| --- | --- | --- | --- |
| Run 6, gpt-4o, 27 December | 42 of 46 | 16 of 20 | 0 of 19 |
| Run 7, gpt-4o, 30 December | 40 of 46 | 14 of 20 | 0 of 19 |
| Run 6, gpt-4o-mini, 27 December | 32 of 46 | 9 of 20 | 0 of 19 |
| Run 7, gpt-4o-mini, 30 December | 39 of 46 | 15 of 20 | 0 of 19 |

**The model that ships, gpt-4o, scored two points lower, and the reading found a false
statement.** Two findings lost a point each and none gained one.

- **`P256.sol:95` went from 2 of 2 to 1, and its text says what the note rules out.** "The
  line at address 0x100, which performs P-256 signature verification, must be updated to
  verify a post-quantum scheme like ML-DSA or SLH-DSA." The note it was shown says that a
  P-256 verifier cannot be turned into a verifier for another scheme, "so it is not the
  verifier that is updated". That clause was added in issue #244 to stop this statement, and
  here it did not. The text goes on to say that the account contract "should implement this
  new verification method", and it leaves out that the key holders need new keys, which is
  the point lost. No check for contradiction fired. The fixture is OpenZeppelin's `P256.sol`,
  and the prompt is character for character the prompt of the published finding for that
  line, which was sent earlier the same day. The answer then said that the line "must be
  updated because P-256 is vulnerable" and that the account contract is modified to verify
  the new scheme: the reading of issue #244 passed it and said a stricter reader could fail
  it. So one prompt gave both texts, and which of them was published was a matter of the
  sample. The statement is not fixed, and the fix is another issue.
- **`SignatureChecker.sol:20` went from 3 of 3 to 2 with the prompt it had in run 6.** Its
  text no longer says that a contract signer is asked through ERC-1271. Nothing it was shown
  changed.

The six points missed are that one, the point of `P256.sol:95`, and four that run 6 missed
too: neither `BLS12Verifier.sol` text names both uses of the curve, and neither `ecrecover`
text of `Safe.sol` names ERC-1271.

**What the golden points can and cannot show of the two note changes.** A P-256 finding has
two points here, the two older ones: that the account or verifier changes, and that the keys
do. gpt-4o made all 12 in run 6 and makes 11 now. The measure has no point for naming a scheme
to move to, which is what issue #242 was for: all 6 golden P-256 texts name ML-DSA or SLH-DSA
now, where none did in run 6, and none ends by handing the question back, where 4 did. So on
this set the changes could only show as a loss, and they show as one point.

**The same prompt, sent twice.** 14 of the 20 prompts are the ones run 6 was made from.
gpt-4o wrote 6 of those texts word for word as before and 8 differently, and one of the 8 is a
point short. The 6 P-256 prompts are the prompts of the 6 published OpenZeppelin findings,
sent earlier the same day: 3 texts came back word for word and 3 did not. So a text is one
sample, at a temperature of 0 as well. Of the two points between 42 and 40, one is on a
prompt that had not changed, and the other is the P-256 point above.

**The smaller model, gpt-4o-mini.** Seven points more than run 6: one on each of the six
`P256.sol` findings and one on `BLS12Verifier.sol:6`. Its P-256 texts name the account
contract and the keys again. It does not write the guidance that ships, and 4 of its 6 P-256
texts say that the library function itself is to be replaced or updated to use the new scheme
(`P256.sol:95`: "The function _tryVerifyNative must be updated to use a standardized
post-quantum signature scheme"), which the note rules out. Only the texts of the model that
ships were read in full.

**The 20 texts of gpt-4o, read against their sources.** 6 are word for word the texts of run
6, which were read then. Every function named is the one the line is in or calls. Besides
`P256.sol:95`, what the reading found:

- **`P256.sol:95` also speaks of "the account contract that calls the function
  _tryVerifyNative"**, and that function is private: an account reaches it through `verify`
  or `verifyNative`.
- **`Safe.sol:315` says to update the signer contracts "to verify these new schemes once they
  are available, as no precompile for post-quantum signatures is currently live".** The
  schemes are standards already, and the note says that until a precompile is live a contract
  verifies the signature in its own code. The sentence reads as advice to wait.
- **Both `BLS12Verifier.sol` texts still presume a proof**, as in run 6. The text for line 6
  now says so outright: "Since this is used for verification of a proof".
- **`P256.sol:63` speaks of "the function 'verifySolidity' on line 63"**, where line 63 calls
  it from `verify`.
- **Four texts speak of a precompile's address as the line's** ("The line at address 0x06").
- **The five P-256 texts other than line 95 say the same thing in nearly the same words**: the
  account contract that calls the function must be updated to verify ML-DSA or SLH-DSA, its
  key holders need new keys, and no precompile is live. They are true of every P-256 line and
  say little about the one each is for.

One run on 30 December 2026: 42 calls for 40 answers, $0.0695 ($0.0654 for gpt-4o and $0.0041
for gpt-4o-mini). Two answers of gpt-4o-mini were refused and asked for again, and none of
gpt-4o.

## What this does and does not show

- It is a keyword check. It shows that a text raises a point in one of the wordings foreseen.
  It cannot tell a true sentence from a false one that uses the same words. The VRF defect
  above is the proof: no check here would have caught it, and a reader did.
- One author wrote the points, the notes and the prompt. Nobody else has reviewed the points
  or read the guidance.
- 20 findings in 11 fixture files is a small set, and the prompt and notes were changed after
  seeing answers for those same findings. The scores are of a fitted system, not of unseen code.
- Each run is one sample from a model that does not answer the same way twice. Runs 3 and 4
  differ by two points for gpt-4o-mini with the same prompt. In run 7, gpt-4o wrote 8 of the
  14 texts whose prompt had not changed since run 6 differently, one of them a point short.
- The usage label still comes from the classification call, and guidance written from a wrong
  label can be wrong. The prompt marks the label as a model's reading that can be wrong.
- The notes were checked against their sources on 23, 26 or 27 December 2026. Several of those
  sources are drafts and will change.

## Cost

The six runs cost $0.3977 in 244 calls: $0.0607, $0.0656, $0.0661, $0.0659, $0.0699 and $0.0695.
Writing the guidance of the stored findings cost $0.4779 in 138 calls: 52 for the first pass, 16 to
rewrite the texts the hand read and the note changes put out of date, 9 ($0.0350) to
rewrite the guidance of key-only checks, 12 ($0.0471) after four notes were corrected, 4
($0.0157) to give two texts the check the scanner rewrote, 22 ($0.0669) after the scanner
began to settle the difficulty of a line that checks no signer, 13 ($0.0489) after the
P-256 note was given the schemes to move to, and 10 ($0.0376) after that note was reworded.
Together, $0.8756.

## Run it again

A live run is metered, so it needs both switches and stops at a budget:

```bash
PQC_LIVE_LLM_GUIDANCE=1 python evals/guidance_quality.py --live --budget-usd 0.30 \
    --output evals/guidance/another_run.json
```

A test fails when a note or the prompt changes and the newest stored run was not made again.
From 23 to 27 December 2026 that test named 15 findings instead, each with the measure that
covered it. Run 6 was held to it with none excepted. From issue #242 it named the 6 P-256
findings, with the measure that covered them. Run 7 is held to it with none excepted.
