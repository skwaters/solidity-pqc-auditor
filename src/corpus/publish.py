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
from corpus.packages import attach_upstream, with_packages
from corpus.pin import load_upstream_pins, verify_tracked_pins

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "corpus" / "tracked_manifest.json"
DEFAULT_PINS = ROOT / "corpus" / "upstream_pins.json"
DEFAULT_OUTPUT = ROOT / "website" / "data" / "findings_index.json"


def build_published_index(
    manifest_path: Path = DEFAULT_MANIFEST,
    pins_path: Path = DEFAULT_PINS,
) -> FindingsIndex:
    """Verify every pin, scan the manifest, then add upstream links and package counts.

    Raises:
        CorpusError: The manifest or pins are invalid, a pin is missing, a vendored
            file is missing or has changed, or an upstream location is not in the
            accepted form.
    """
    manifest = load_corpus_manifest(manifest_path)
    pins = load_upstream_pins(pins_path)
    verify_tracked_pins(manifest, pins, manifest_dir=manifest_path.parent)
    scanned = scan_corpus(manifest, manifest_dir=manifest_path.parent)
    return with_packages(attach_upstream(scanned, manifest, pins))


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
    linked = sum(1 for entry in index.entries for finding in entry.findings if finding.upstream_url)
    print(f"  {linked} findings link to their upstream line")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
