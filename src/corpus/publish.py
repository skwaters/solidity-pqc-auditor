"""Check the pins, scan the tracked corpus and write the stored findings index.

Run after a change to the tracked manifest, a vendored source or the scanner rules:

    python -m corpus.publish

The command stops before writing when a tracked entry has no pin record or a
vendored file no longer matches its recorded SHA-256.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from corpus.index import FindingsIndex, scan_corpus, write_findings_index
from corpus.manifest import load_corpus_manifest
from corpus.pin import load_upstream_pins, verify_tracked_pins

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "corpus" / "tracked_manifest.json"
DEFAULT_PINS = ROOT / "corpus" / "upstream_pins.json"
DEFAULT_OUTPUT = ROOT / "website" / "data" / "findings_index.json"


def build_published_index(
    manifest_path: Path = DEFAULT_MANIFEST,
    pins_path: Path = DEFAULT_PINS,
) -> FindingsIndex:
    """Verify every pin, then scan the manifest.

    Raises:
        CorpusError: The manifest or pins are invalid, a pin is missing, or a
            vendored file is missing or has changed.
    """
    manifest = load_corpus_manifest(manifest_path)
    verify_tracked_pins(manifest, load_upstream_pins(pins_path), manifest_dir=manifest_path.parent)
    return scan_corpus(manifest, manifest_dir=manifest_path.parent)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan the tracked corpus and write the stored findings index."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Corpus manifest")
    parser.add_argument("--pins", type=Path, default=DEFAULT_PINS, help="Upstream pin records")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Index to write")
    args = parser.parse_args(argv)

    index = build_published_index(args.manifest, args.pins)
    write_findings_index(index, args.output)
    summary = index.summary
    print(f"Wrote {args.output}")
    print(f"  {summary.finding_count} findings in {summary.successful_scans} sources")
    print(f"  {summary.repositories_without_named_sinks} sources have no named sinks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
