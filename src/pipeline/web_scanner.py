"""Bundle the scanner's source for the website's Auditor page.

The page runs the scanner itself, not a copy written in another language: the
Python files under ``src/scanner/`` are shipped to the browser and run there under
Pyodide. This module collects those files into one JSON document that the page
fetches.

The bundle holds ``scanner.web`` and every scanner module it imports, found by
reading the imports. Any other import must come from the standard library, so the
bundle cannot quietly start to depend on something the browser does not have.
It also holds the sink kind of each pattern label and the limits the page states.

Regenerate the bundle after any change under ``src/scanner/``:

    python -m pipeline.web_scanner

No model call is made here.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
from pathlib import Path

from pydantic import Field, ValidationError

from llm.classifier import map_matched_pattern_to_primitive
from scanner.limits import MAX_UNTRUSTED_FINDINGS
from scanner.sink_scanner import scanner_patterns
from scanner.web import WEB_MAX_SOURCE_CHARS
from schemas.audit_schema import StrictAuditModel

ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = ROOT / "src"
DEFAULT_OUTPUT = ROOT / "website" / "data" / "scanner_bundle.json"

SCANNER_PACKAGE = "scanner"
ENTRY_MODULE = "scanner.web"
ENTRY_FUNCTION = "scan_to_json"


class WebScannerError(ValueError):
    """Raised when the scanner cannot be bundled or a bundle is unusable."""


class ScannerBundle(StrictAuditModel):
    """Everything the Auditor page needs to run the scanner.

    Attributes:
        entry_module: The module the page imports.
        entry_function: The function in it that the page calls with the source.
        max_source_chars: Longest source the entry function accepts.
        max_findings: Most findings it reports.
        kinds: Pattern label to sink kind, for every label the scanner reports.
        files: Path relative to the package root to file contents.
        sha256: Digest of ``files``, as ``files_digest`` computes it.
    """

    entry_module: str = Field(min_length=1)
    entry_function: str = Field(min_length=1)
    max_source_chars: int = Field(gt=0)
    max_findings: int = Field(gt=0)
    kinds: dict[str, str] = Field(min_length=1)
    files: dict[str, str] = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def module_path(module: str, source_root: Path = SOURCE_ROOT) -> Path:
    """The file that holds ``module``, such as ``scanner/web.py`` for ``scanner.web``."""
    return source_root.joinpath(*module.split(".")).with_suffix(".py")


def imported_modules(source: str) -> set[str]:
    """Every module that ``source`` imports, by absolute name.

    Raises:
        WebScannerError: The source uses a relative import, which would not
            resolve the same way once the files are unpacked in the browser.
    """
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module is None:
                raise WebScannerError("relative imports cannot be bundled")
            modules.add(node.module)
    return modules


def bundled_modules(
    entry_module: str = ENTRY_MODULE,
    source_root: Path = SOURCE_ROOT,
) -> list[str]:
    """``entry_module`` and every scanner module it imports, directly or not, sorted.

    Raises:
        WebScannerError: A module in the set imports something that is neither a
            scanner module nor part of the standard library, or names a scanner
            module that has no file.
    """
    found: set[str] = set()
    waiting = [entry_module]
    while waiting:
        module = waiting.pop()
        if module in found:
            continue
        path = module_path(module, source_root)
        if not path.is_file():
            raise WebScannerError(f"{module} has no file at {path}")
        found.add(module)
        for imported in sorted(imported_modules(path.read_text(encoding="utf-8"))):
            top_level = imported.split(".")[0]
            if top_level == SCANNER_PACKAGE:
                if imported != SCANNER_PACKAGE:
                    waiting.append(imported)
            elif top_level not in sys.stdlib_module_names:
                raise WebScannerError(
                    f"{module} imports {imported}, which is not in the standard library"
                )
    return sorted(found)


def bundle_files(
    entry_module: str = ENTRY_MODULE,
    source_root: Path = SOURCE_ROOT,
) -> dict[str, str]:
    """The files to ship: the package marker and each bundled module, by relative path."""
    marker = source_root / SCANNER_PACKAGE / "__init__.py"
    if not marker.is_file():
        raise WebScannerError(f"{marker} is missing")
    files = {f"{SCANNER_PACKAGE}/__init__.py": marker.read_text(encoding="utf-8")}
    for module in bundled_modules(entry_module, source_root):
        path = module_path(module, source_root)
        files[path.relative_to(source_root).as_posix()] = path.read_text(encoding="utf-8")
    return dict(sorted(files.items()))


def files_digest(files: dict[str, str]) -> str:
    """SHA-256 over the file paths and contents, in path order."""
    canonical = json.dumps(sorted(files.items()), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def pattern_kinds() -> dict[str, str]:
    """The sink kind of every pattern label, by the mapping the pipeline reports with."""
    return {
        pattern: map_matched_pattern_to_primitive(pattern).value for pattern in scanner_patterns()
    }


def build_bundle() -> ScannerBundle:
    """Bundle the scanner as it is in this checkout."""
    files = bundle_files()
    return ScannerBundle(
        entry_module=ENTRY_MODULE,
        entry_function=ENTRY_FUNCTION,
        max_source_chars=WEB_MAX_SOURCE_CHARS,
        max_findings=MAX_UNTRUSTED_FINDINGS,
        kinds=pattern_kinds(),
        files=files,
        sha256=files_digest(files),
    )


def render_bundle(bundle: ScannerBundle) -> str:
    """The bundle as the JSON document the page fetches."""
    return json.dumps(bundle.model_dump(mode="json"), indent=2, ensure_ascii=True) + "\n"


def write_bundle(bundle: ScannerBundle, path: Path = DEFAULT_OUTPUT) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_bundle(bundle), encoding="utf-8")


def load_bundle(path: Path = DEFAULT_OUTPUT) -> ScannerBundle:
    """Read a published bundle.

    Raises:
        WebScannerError: The file is missing, is not a bundle, or its digest does
            not match its files.
    """
    try:
        bundle = ScannerBundle.model_validate_json(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise WebScannerError(f"could not read {path}: {exc}") from exc
    except ValidationError as exc:
        raise WebScannerError(f"{path} is not a scanner bundle: {exc}") from exc
    if files_digest(bundle.files) != bundle.sha256:
        raise WebScannerError(f"{path} does not match its own digest")
    return bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bundle the scanner for the website.")
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT, help="Where to write the bundle"
    )
    args = parser.parse_args(argv)

    bundle = build_bundle()
    write_bundle(bundle, args.output)
    size = sum(len(text) for text in bundle.files.values())
    print(f"Wrote {args.output}")
    print(f"  {len(bundle.files)} files, {size} characters")
    print(f"  {len(bundle.kinds)} pattern labels")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
