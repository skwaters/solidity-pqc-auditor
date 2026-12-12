# Design direction

Locked visual system for the website in `website/`. Hallmark and related skills
treat this file as the project design source.

**Primary inspiration:** [pq.ethereum.org](https://pq.ethereum.org/), confirmed
by the project owner on 10 Dec 2026. Use its atmosphere and craft. Do not copy
its marks, illustrations, headlines, or artwork.

See `.cursor/skills/pqc-auditor-site/SKILL.md` for tokens, layout language, and
copy rules.

The site in `website/` is built to this file. Its tokens are declared at the top of
`website/styles.css`.

## Intent

A quiet, scientific Ethereum security tool. Near-black field, warm cream type,
one violet accent, generous vertical rhythm, and real audit material instead of
marketing decoration.

## System

- **Type:** Figtree at weight 900 with tight tracking for headlines, 400 for body
  text. JetBrains Mono, uppercase and tracked, for navigation, controls, table heads
  and field names. Both are variable fonts served from `website/fonts/`, so a page
  asks no other site for anything.
- **Grid:** a 1200px column. A section sets its heading on the left and its content
  on the right, and stacks below 900px.
- **Controls:** square, with a cream hairline border. The one filled accent control
  is the header action.
- **Code:** source is shown with its line numbers, and the cited line is marked with
  the accent.
- **Graphics:** drawn from the project's data files, once, with no animation. The
  homepage graphic shows one column for each tracked source and one mark for each
  stored finding.
- **Motion:** one short settle on the homepage headline, switched off under
  `prefers-reduced-motion`.

## Surfaces

- One dark canvas across home, findings, auditor, method, and docs.
- Hairline rules, square outline controls, little radius.
- Timeline and pipeline diagrams for sequence and architecture.
- Findings in monospace, with real file, line, and snippet citations.

## Secondary references

OpenZeppelin contributes restraint in security copy. Uniswap contributes a
focused working surface for the auditor. Institutional paper and Aave pills
are optional accents, not the main look.

## Non-goals

- Cloning pq.ethereum.org or the other reference sites.
- Decorative dashboards with invented metrics.
- Changing scanner or LLM architecture to suit the UI.
