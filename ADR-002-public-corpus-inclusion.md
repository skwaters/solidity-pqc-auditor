# ADR-002: Public Corpus Inclusion Rule and Seed Set

## Context

The auditor currently waits for a local Solidity file or directory. A public
index is more useful when the project scans a pinned collection of widely used
sources. Membership must be explicit before any crawl or website view is built.

Popularity is not one measurement. GitHub stars, package dependents, and
deployed usage describe different things. An unbounded scan of every public
repository is out of scope for the first corpus.

## Decision

The first corpus is a curated seed set of public sources that many applications
depend on. Each entry records:

* `corpus_id`: stable source identity used by the index
* `source_identity`: public project identity
* `public_location`: public source location
* `revision`: pinned revision of the scanned source
* `usage_signal`: the reuse signal that justifies inclusion
* `local_path`: local or fixture path used for the scan

Initial seed sources, represented by the repository golden fixtures at revision
`golden-v1`:

| corpus_id | source_identity | public_location | usage_signal |
| --- | --- | --- | --- |
| openzeppelin-ecdsa | OpenZeppelin Contracts ECDSA | github.com/OpenZeppelin/openzeppelin-contracts | foundational library dependency used by many Solidity applications |
| safe-smart-account | Safe smart account | github.com/safe-global/safe-smart-account | widely integrated smart-account protocol |
| erc20-control | OpenZeppelin ERC-20 control fixture | github.com/OpenZeppelin/openzeppelin-contracts | control source used to confirm the index can record zero named sinks |
| openzeppelin-p256 | OpenZeppelin Contracts P256 | github.com/OpenZeppelin/openzeppelin-contracts | foundational library dependency for P256 verification |

Findings are cryptographic dependencies with citations, pinned to corpus id,
revision, file, and line. Scan-only `OTHER` / `UNKNOWN` values remain
unclassified.

Public index counts, including the share of tracked repositories with no named
sinks, must come from stored scan results.

Later expansion may admit another public source only when a published usage
signal meets a published minimum threshold. Sources below that threshold, missing
a usage measurement, or duplicating an indexed identity and revision are rejected.

The published expansion rule uses npm weekly downloads of the publishing package.
The minimum is 10000 downloads in the measurement window. Recorded measurements
live in `corpus/usage_measurements.json`. The tracked set is
`corpus/tracked_manifest.json`.

Tracked entries that map to a public upstream file record that file's commit SHA
as `revision` and scan a vendored copy under `corpus/sources/`. Pin metadata lives
in `corpus/upstream_pins.json`. OpenZeppelin sources are pinned to tag `v5.1.0`
commit `69c8def5f222ff96f2b5beff05dfba996368aa79`. Safe `Safe.sol` is pinned to
tag `v1.4.1` commit `bf943f80fec5ac647159d26161446ac5d716a294`. The seed manifest
keeps the local golden fixtures at `golden-v1` so evaluation fixtures stay
available.

`groth16-pairing-verifier` stays on the local evaluation fixture at
`eval-fixture-v1` because that source has no upstream file in the recorded public
location.

## Consequences

* The first index is small, pinned, and repeatable from local fixtures.
* Website and MCP views can publish only stored scan counts.
* Broader discovery waits on the usage-threshold rule rather than an open crawl.
