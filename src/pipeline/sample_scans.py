"""Store the scan-only result of each sample on the website's Auditor page.

The page shows a sample's stored result until the scanner has loaded in the
browser, and in its place where the scanner cannot start. This module scans
every Solidity file under ``website/samples/`` and writes the reports to one
JSON document the page fetches.

Each sample is scanned as the page scans pasted text: the text alone, without
following imports, with the same context window. So the stored result of a
sample is what a visitor gets by pressing Scan, apart from the semantic fields,
which stay unset in both. What a model says about each sample finding is stored
apart, by ``llm.sample_classifier``.

Regenerate the file after any change under ``src/scanner/`` or to a sample:

    python -m pipeline.sample_scans

No model call is made here.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from pipeline.audit import build_scan_only_report
from scanner.sink_scanner import scan_solidity_source
from scanner.web import WEB_WINDOW_SIZE
from schemas.audit_schema import AuditReport

ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = ROOT / "website" / "samples"
DEFAULT_OUTPUT = ROOT / "website" / "data" / "sample_scans.json"
# The folder each sample finding names as its file's. It is the samples' place in the
# repository, so a model can be shown the path.
SHOWN_UNDER = "website/samples"

_SCANS = TypeAdapter(dict[str, AuditReport])


class SampleScansError(ValueError):
    """Raised when the samples cannot be scanned or a stored file is unusable."""


def sample_names(samples_dir: Path = SAMPLES_DIR) -> list[str]:
    """The file name of every sample, sorted.

    Raises:
        SampleScansError: The directory is missing or holds no Solidity file.
    """
    if not samples_dir.is_dir():
        raise SampleScansError(f"{samples_dir} is not a directory")
    names = sorted(path.name for path in samples_dir.glob("*.sol") if path.is_file())
    if not names:
        raise SampleScansError(f"{samples_dir} holds no Solidity file")
    return names


def scan_sample_sinks(path: Path, shown_as: str) -> list[dict[str, str | int]]:
    """What the scanner finds in one sample, with ``shown_as`` as its file path.

    Raises:
        SampleScansError: The file cannot be read as text.
    """
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SampleScansError(f"could not read {path}: {type(exc).__name__}") from exc
    return scan_solidity_source(source, file_path=shown_as, window_size=WEB_WINDOW_SIZE)


def scan_sample(path: Path, shown_as: str) -> AuditReport:
    """The scan-only report of one sample, with ``shown_as`` as its file path.

    Raises:
        SampleScansError: The file cannot be read as text.
    """
    return build_scan_only_report(scan_sample_sinks(path, shown_as))


def build_sample_scans(
    samples_dir: Path = SAMPLES_DIR, shown_under: str = SHOWN_UNDER
) -> dict[str, AuditReport]:
    """The report of every sample, by file name.

    Args:
        samples_dir: Where the samples are.
        shown_under: The folder each finding's ``file_path`` names. It is fixed
            text, so the file is the same wherever the repository is checked out.
    """
    return {
        name: scan_sample(samples_dir / name, f"{shown_under}/{name}")
        for name in sample_names(samples_dir)
    }


def render_sample_scans(scans: dict[str, AuditReport]) -> str:
    """The reports as the JSON document the page fetches."""
    document = {name: scans[name].model_dump(mode="json") for name in sorted(scans)}
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"


def write_sample_scans(scans: dict[str, AuditReport], path: Path = DEFAULT_OUTPUT) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_sample_scans(scans), encoding="utf-8")


def load_sample_scans(path: Path = DEFAULT_OUTPUT) -> dict[str, AuditReport]:
    """Read a stored file.

    Raises:
        SampleScansError: The file is missing or is not a set of reports.
    """
    try:
        return _SCANS.validate_json(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SampleScansError(f"could not read {path}: {type(exc).__name__}") from exc
    except ValidationError as exc:
        raise SampleScansError(f"{path} is not a set of sample scans: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Store the scan of each website sample.")
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT, help="Where to write the stored scans"
    )
    parser.add_argument(
        "--samples", type=Path, default=SAMPLES_DIR, help="The folder that holds the samples"
    )
    args = parser.parse_args(argv)
    try:
        scans = build_sample_scans(args.samples)
    except SampleScansError as exc:
        print(f"sample scans not written: {exc}")
        return 1
    write_sample_scans(scans, args.output)
    findings = sum(len(report.findings) for report in scans.values())
    print(f"Wrote {args.output}")
    print(f"  {len(scans)} samples, {findings} findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
