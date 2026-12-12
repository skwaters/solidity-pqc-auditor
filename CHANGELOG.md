# Changelog

## 0.4.0

Redesigns the website, serves everything on it from the site itself, and reports a signature call that is encoded and sent in one statement on the line of the call.

- The website is redesigned as one system on all five pages: heavy headlines, a 1200px grid, mono uppercase labels, and a shared header and footer. The homepage animation is replaced by a graphic that is drawn once from the stored findings, with one column for each tracked source and one mark for each finding.
- Source context on the Auditor and Findings pages has line numbers with the cited line marked, and stays inside its panel. On the Findings page the detail of a finding opens under its row.
- The website serves its own fonts, so a page makes no request to another host and its content policy names no other site. The two font files are under the SIL Open Font License 1.1 and are recorded in `THIRD_PARTY_NOTICES.md`.
- A tracked signature function that is encoded and sent in one statement, such as `signer.staticcall(abi.encodeWithSelector(IERC1271.isValidSignature.selector, ...))`, is reported on the line of the low-level call. Before, it was reported on the line with the function name.
- On the untouched split the scanner now reports 22 of 23 labelled sinks (96% recall), and 22 of its 22 findings match a label (100% precision). The first run reported 21 of 23 and 21 of 22. The rule above was changed with that result known, so the figures now are not a first-run measurement.
- A second scan of an equal text costs no more than the first. At 1,000,000 characters a repeat scan took up to 3.23 s and now takes 0.40 s.
- Every page of the website carries link-preview tags, a preview image and an icon.
- The README opens with the summary the homepage gives, a link to the live site and a screenshot of it.

## 0.3.0

Makes the scanner safe to run on text from strangers, moves the website's Auditor into the browser, and adds a stricter benchmark on files the scanner had never been run on.

- Untouched benchmark split: 12 upstream files from 12 repositories, chosen and labelled before the scanner was first run on them. The scanner reports 21 of 23 labelled sinks (91% recall), and 21 of its 22 findings match a label (95% precision). The split is reported apart from the held-out set, whose figures are unchanged.
- The Auditor page scans pasted Solidity in the visitor's browser. It runs the scanner's own Python files on Pyodide, uploads nothing and makes no request to another host.
- Scan time stays linear on hostile input. An unclosed `assembly {` block of 60 KB took 9.25 s and now takes 0.02 s. Posted source over 1,000,000 characters is refused, and limits bound what one piece of syntax can cost.
- The local HTTP API refuses requests from other sites, requests addressed to another host name, bodies over 8 MiB and malformed input. Its errors no longer repeat the rejected input.
- OpenZeppelin Upgradeable library calls and selectors stored part-way into a memory word in assembly are reported. The stored corpus findings went from 42 to 45.
- The Findings page links 42 of the 45 stored findings to their line in the upstream repository at the pinned commit, and summarises findings by package and sink kind.
- Full-mode LLM classifications of the 45 stored findings are published on the Findings page, each with the model that produced it. A metered client refuses a call that could take a run past its budget.
- Full-mode prompts state the allowed values of each field and feed the error of a rejected answer back to the model. In a live run before this fix, no finding was classified.
- `THIRD_PARTY_NOTICES.md` lists every vendored Solidity file with its upstream, commit and licence, and the licence texts are in `third_party/licenses/`.

## 0.2.0

Adds a per-sink benchmark on code the scanner was not written against, and the scanner rules that benchmark called for.

- Held-out benchmark that scores the scanner per sink on 48 upstream files from 37 repositories, with hand-written labels: 92% recall (113 of 123 labelled sinks) and 99% precision (113 of 114 findings).
- Four indirect sink kinds: ERC-1271 calls, ERC-2612 and DAI-style permits, ERC-721 permits, and Permit2 calls. The scanner now reports 12 kinds.
- Precompile calls are matched by the address argument in any notation: hex, decimal, `address(N)` or a named constant.
- Library verification calls attached with `using ... for`, and calls into Solady, WebAuthn and FreshCryptoLib.
- ERC-1271 and permit calls written in assembly, found by the selector stored where the call input starts.
- Constants that a relative import brings into a file are resolved, so a precompile address or selector defined in another file is followed.
- Tracked corpus widened from 7 to 31 sources, each pinned to an upstream revision, with 42 stored findings.
- Golden fixtures for ERC20Permit and CompatibilityFallbackHandler, and an optional live LLM evaluation harness.
- Website published on GitHub Pages. The homepage lists every sink kind from the scanner's rule tables and shows benchmark figures generated from the evals.
- MCP server installable as a command.
- MIT LICENSE file, and branch protection on `main` with required CI checks.

## 0.1.0

First tagged release of the Solidity cryptographic dependency auditor.

- Deterministic sink scanning with comment stripping and line-accurate citations.
- Strict audit schemas, LLM classification, and citation guardrails.
- CLI, directory discovery, Markdown reports, and the thin HTTP API.
- Full-mode classification with context tools, reference notes, investigation, and stored-finding retrieval.
- Golden evals for SignatureChecker, RSA, BN254 pairing, BLS12-381, and modexp fixtures.
- Tracked corpus expansion using recorded npm weekly downloads.
- Website auditor scans submitted to the local HTTP API.
- Pinned seed corpus, stored findings index, MCP handlers, and the static website.
