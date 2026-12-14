"""Catalogue of the sink kinds the scanner reports, for the website and the README.

Each ``PrimitiveType`` has one entry: a title, a one-sentence description, and the
``matched_pattern`` labels the scanner can report for it. The labels are not typed
here. They come from ``scanner_patterns()`` and are assigned to a kind by the same
mapping the pipeline uses to build a report.

Regenerate the published copies after a change to the scanner rules or the kinds:

    python -m pipeline.sink_catalog

No model call is made here.
"""

from __future__ import annotations

import argparse
from enum import StrEnum
from pathlib import Path

from pydantic import Field, ValidationError, model_validator

from llm.classifier import map_matched_pattern_to_primitive
from scanner.sink_scanner import scanner_patterns
from schemas.audit_schema import PrimitiveType, StrictAuditModel

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "website" / "data" / "sink_kinds.json"
DEFAULT_README = ROOT / "README.md"
README_BLOCK_START = "<!-- sink-kinds:start -->"
README_BLOCK_END = "<!-- sink-kinds:end -->"


class SinkCatalogError(ValueError):
    """Raised when the catalogue or one of its published copies is unusable."""


class SinkGroup(StrEnum):
    """Who performs the check that a sink depends on."""

    SIGNATURE = "SIGNATURE"
    PRECOMPILE = "PRECOMPILE"
    INDIRECT = "INDIRECT"


class SinkKindEntry(StrictAuditModel):
    """One sink kind as it is shown to a reader."""

    kind: PrimitiveType
    title: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    patterns: list[str] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _patterns_are_distinct_labels(self) -> SinkKindEntry:
        if any(not pattern.strip() for pattern in self.patterns):
            raise ValueError("a pattern label must not be blank")
        if len(set(self.patterns)) != len(self.patterns):
            raise ValueError("a pattern label is listed twice")
        return self


class SinkGroupEntry(StrictAuditModel):
    """A titled group of sink kinds."""

    group: SinkGroup
    title: str = Field(..., min_length=1)
    kinds: list[SinkKindEntry] = Field(..., min_length=1)


class SinkCatalog(StrictAuditModel):
    """Every sink kind, grouped. Each kind and each pattern label appears once."""

    groups: list[SinkGroupEntry] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _covers_every_kind_once(self) -> SinkCatalog:
        groups = [entry.group for entry in self.groups]
        if len(set(groups)) != len(groups):
            raise ValueError("a group is listed twice")
        kinds = [kind.kind for kind in self.kinds()]
        if len(set(kinds)) != len(kinds):
            raise ValueError("a sink kind is listed twice")
        missing = [kind.value for kind in PrimitiveType if kind not in kinds]
        if missing:
            raise ValueError(f"sink kinds without an entry: {', '.join(missing)}")
        patterns = [pattern for kind in self.kinds() for pattern in kind.patterns]
        if len(set(patterns)) != len(patterns):
            raise ValueError("a pattern label is listed under two kinds")
        return self

    def kinds(self) -> list[SinkKindEntry]:
        """Every kind entry, in display order."""
        return [kind for group in self.groups for kind in group.kinds]


_GROUP_TITLES: dict[SinkGroup, str] = {
    SinkGroup.SIGNATURE: "Signatures the contract checks itself",
    SinkGroup.PRECOMPILE: "Pairing and big-number precompiles",
    SinkGroup.INDIRECT: "Signatures another contract checks",
}

# Kind -> (group, title, summary). The order here is the display order.
_KIND_TEXT: dict[PrimitiveType, tuple[SinkGroup, str, str]] = {
    PrimitiveType.ECRECOVER: (
        SinkGroup.SIGNATURE,
        "ecrecover",
        "The ecrecover builtin, or a low-level call to precompile 0x01. "
        "It recovers the signer of a secp256k1 signature.",
    ),
    PrimitiveType.ECDSA: (
        SinkGroup.SIGNATURE,
        "ECDSA library",
        "A recover or tryRecover call on an ECDSA library such as OpenZeppelin or Solady, "
        "called by name or attached with a using directive.",
    ),
    PrimitiveType.SIGNATURE_CHECKER: (
        SinkGroup.SIGNATURE,
        "Signature checker library",
        "An isValidSignatureNow call on OpenZeppelin SignatureChecker or Solady "
        "SignatureCheckerLib. These accept both account and contract signers.",
    ),
    PrimitiveType.P256: (
        SinkGroup.SIGNATURE,
        "P-256 (secp256r1)",
        "A low-level call to precompile 0x100, a verification call on a P256, WebAuthn or "
        "FreshCryptoLib library, or a P-256 verification function the file defines. "
        "Passkey signatures use this curve.",
    ),
    PrimitiveType.RSA: (
        SinkGroup.SIGNATURE,
        "RSA",
        "A PKCS #1 verification call on the OpenZeppelin RSA library.",
    ),
    PrimitiveType.BN254_PRECOMPILE: (
        SinkGroup.PRECOMPILE,
        "BN254 precompiles",
        "A low-level call to precompile 0x06, 0x07 or 0x08: point addition, scalar "
        "multiplication and the pairing check. Groth16 and PLONK verifiers use them.",
    ),
    PrimitiveType.BLS12_PRECOMPILE: (
        SinkGroup.PRECOMPILE,
        "BLS12-381 precompiles",
        "A low-level call to a precompile from 0x0b to 0x11, the BLS12-381 operations "
        "that EIP-2537 added.",
    ),
    PrimitiveType.MODEXP_PRECOMPILE: (
        SinkGroup.PRECOMPILE,
        "Modular exponentiation",
        "A low-level call to precompile 0x05. RSA verification and the field arithmetic "
        "in curve libraries are built on it.",
    ),
    PrimitiveType.ERC1271: (
        SinkGroup.INDIRECT,
        "ERC-1271 contract signatures",
        "An isValidSignature call to another contract, written as a Solidity call, through "
        "an ABI encoder, or in assembly. The signer contract chooses the scheme.",
    ),
    PrimitiveType.ERC2612_PERMIT: (
        SinkGroup.INDIRECT,
        "ERC-20 permit",
        "An ERC-2612 or DAI-style permit call that passes v, r and s, so the token checks "
        "a secp256k1 signature.",
    ),
    PrimitiveType.ERC721_PERMIT: (
        SinkGroup.INDIRECT,
        "ERC-721 permit",
        "A permit call for one token ID that passes v, r and s, as Uniswap v3 positions do.",
    ),
    PrimitiveType.PERMIT2: (
        SinkGroup.INDIRECT,
        "Permit2",
        "A permit, permitTransferFrom or permitWitnessTransferFrom call to Permit2, which "
        "checks the owner's signature.",
    ),
    PrimitiveType.ERC4337_VALIDATION: (
        SinkGroup.INDIRECT,
        "ERC-4337 account and paymaster validation",
        "A validateUserOp call on an account or a validatePaymasterUserOp call on a paymaster, "
        "as an ERC-4337 EntryPoint makes. The contract called approves for itself and chooses "
        "the scheme.",
    ),
    PrimitiveType.ERC4337_AGGREGATOR: (
        SinkGroup.INDIRECT,
        "ERC-4337 signature aggregator",
        "A validateSignatures call on an ERC-4337 aggregator, which checks the signatures of "
        "several user operations at once with a scheme of its own.",
    ),
}


def patterns_by_kind(patterns: tuple[str, ...] | None = None) -> dict[PrimitiveType, list[str]]:
    """Group scanner pattern labels by the kind the pipeline maps them to."""
    grouped: dict[PrimitiveType, list[str]] = {}
    for pattern in scanner_patterns() if patterns is None else patterns:
        grouped.setdefault(map_matched_pattern_to_primitive(pattern), []).append(pattern)
    return grouped


def build_sink_catalog(patterns: tuple[str, ...] | None = None) -> SinkCatalog:
    """Build the catalogue from the kind text and the scanner's pattern labels.

    Raises:
        SinkCatalogError: A kind has no text or no pattern label.
    """
    by_kind = patterns_by_kind(patterns)
    undescribed = [kind.value for kind in by_kind if kind not in _KIND_TEXT]
    if undescribed:
        raise SinkCatalogError(f"sink kinds without text: {', '.join(undescribed)}")
    groups: dict[SinkGroup, list[SinkKindEntry]] = {}
    try:
        for kind, (group, title, summary) in _KIND_TEXT.items():
            entry = SinkKindEntry(
                kind=kind, title=title, summary=summary, patterns=by_kind.get(kind, [])
            )
            groups.setdefault(group, []).append(entry)
        return SinkCatalog(
            groups=[
                SinkGroupEntry(group=group, title=_GROUP_TITLES[group], kinds=kinds)
                for group, kinds in groups.items()
            ]
        )
    except ValidationError as exc:
        raise SinkCatalogError(f"sink catalogue is incomplete: {exc}") from exc


def render_sink_catalog(catalog: SinkCatalog) -> str:
    """Serialize the catalogue exactly as it is committed."""
    return catalog.model_dump_json(indent=2) + "\n"


def write_sink_catalog(catalog: SinkCatalog, path: Path = DEFAULT_OUTPUT) -> None:
    """Write the catalogue to the website data directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_sink_catalog(catalog), encoding="utf-8")


def load_sink_catalog(path: Path = DEFAULT_OUTPUT) -> SinkCatalog:
    """Load and validate a published catalogue."""
    if not path.is_file():
        raise SinkCatalogError(f"sink catalogue not found: {path}")
    try:
        return SinkCatalog.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise SinkCatalogError(f"invalid sink catalogue {path}: {exc}") from exc


def render_readme_block(catalog: SinkCatalog) -> str:
    """Render the README table between the sink-kind markers."""
    lines = [
        README_BLOCK_START,
        "| Sink kind | What is reported | Pattern labels |",
        "| :--- | :--- | :--- |",
    ]
    for kind in catalog.kinds():
        labels = ", ".join(f"`{pattern}`" for pattern in kind.patterns)
        lines.append(f"| `{kind.kind.value}` | {kind.summary} | {labels} |")
    lines.append(README_BLOCK_END)
    return "\n".join(lines)


def replace_readme_block(readme_text: str, block: str) -> str:
    """Swap the sink-kind section of the README for ``block``."""
    if readme_text.count(README_BLOCK_START) != 1 or readme_text.count(README_BLOCK_END) != 1:
        raise SinkCatalogError("README must contain exactly one sink-kind block")
    start = readme_text.index(README_BLOCK_START)
    end = readme_text.index(README_BLOCK_END) + len(README_BLOCK_END)
    if end < start:
        raise SinkCatalogError("sink-kind markers are out of order in the README")
    return readme_text[:start] + block + readme_text[end:]


def update_readme(catalog: SinkCatalog, readme_path: Path = DEFAULT_README) -> None:
    """Write the catalogue table into the README block."""
    text = readme_path.read_text(encoding="utf-8")
    readme_path.write_text(
        replace_readme_block(text, render_readme_block(catalog)), encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the sink-kind catalogue.")
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT, help="Where to write the JSON catalogue"
    )
    parser.add_argument(
        "--readme", type=Path, default=DEFAULT_README, help="README whose block to update"
    )
    args = parser.parse_args(argv)

    catalog = build_sink_catalog()
    write_sink_catalog(catalog, args.output)
    update_readme(catalog, args.readme)
    kinds = catalog.kinds()
    print(f"Wrote {args.output}")
    print(f"Updated {args.readme}")
    print(f"  {len(kinds)} sink kinds in {len(catalog.groups)} groups")
    print(f"  {sum(len(kind.patterns) for kind in kinds)} pattern labels")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
