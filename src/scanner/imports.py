"""Collect the constants that relative imports bring into a Solidity file.

A call target or a stored selector is often a named constant, and the constant is
often declared in another file:

    import "./Precompiles.sol";
    import {Ecrecover_precompile} from "./ConsiderationConstants.sol";

This module follows such imports from the scanned file and returns the constant
declarations they make visible, so the scanner can resolve the names.

What is followed:

* ``import "./A.sol";`` makes every constant in ``A.sol`` visible, together with
  whatever ``A.sol`` imports in the same way.
* ``import {X, Y as Z} from "./A.sol";`` makes only the listed names visible, under
  their local names. A listed name may be a constant, or a contract or library,
  whose constants then become visible for code that inherits from it. A name that
  ``A.sol`` itself imports is followed into the next file.

What is not:

* ``import * as N from "./A.sol";`` and ``import "./A.sol" as N;``. The constant is
  then written ``N.NAME``, which the scanner does not resolve.
* Import paths that do not start with ``./`` or ``../``. Resolving a remapped or
  package path needs the project's build configuration.
* Import paths that do not end with ``.sol``.
* Files that are missing, cannot be read, or are larger than
  ``MAX_IMPORTED_FILE_BYTES``. They are skipped.

The search stops ``MAX_IMPORT_DEPTH`` files away from the scanned file and after
``MAX_IMPORTED_FILES`` files have been read, so a long chain or a cycle ends.

A constant declared inside an imported contract or library is made visible under
its bare name. The module does not check that the scanned file inherits from it.

Only files reached through imports are read, and only their constant declarations
are used. Standard library only.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from pathlib import Path

from scanner.brackets import matching_close
from scanner.lexer import prepare_source_for_scan, strip_solidity_comments

MAX_IMPORT_DEPTH = 8
MAX_IMPORTED_FILES = 64
MAX_IMPORTED_FILE_BYTES = 1_000_000

_IMPORT = re.compile(r"(?<![.\w$])import\b(?P<body>[^;]*);")
_NAMED = re.compile(r"\{(?P<names>[^{}]*)\}\s*from")
_NAMESPACE_BEFORE = re.compile(r"\*\s*as\s+[A-Za-z_$][\w$]*\s+from")
_NAMESPACE_AFTER = re.compile(r"as\s+[A-Za-z_$][\w$]*")
_SYMBOL = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)(?:\s+as\s+(?P<alias>[A-Za-z_$][\w$]*))?")
_CONSTANT = re.compile(
    r"(?<![.\w$])(?P<type>address(?:\s+payable)?|uint\d*|bytes\d+)\s+"
    r"(?P<modifiers>(?:(?:public|private|internal|constant|immutable)\s+)+)"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<value>[^;{}]+);"
)
_SCOPE = re.compile(
    r"(?<![.\w$])(?:contract|library|interface)\s+(?P<name>[A-Za-z_$][\w$]*)[^{};]*\{"
)


@dataclass(frozen=True)
class ImportDirective:
    """One ``import`` statement.

    Attributes:
        path: The import path as written.
        symbols: For ``import {A, B as C} from``, the pairs ``(name in the imported
            file, local name)``. ``None`` for every other form.
        namespace: True for ``import * as N from`` and ``import "path" as N``.
    """

    path: str
    symbols: tuple[tuple[str, str], ...] | None = None
    namespace: bool = False


@dataclass(frozen=True)
class ConstantDeclaration:
    """A constant with a value, as declared in a source file.

    Attributes:
        type_name: The declared type with single spaces, such as ``uint256``.
        name: The name it is visible under.
        value: The value expression, as written.
        scope: The contract, library or interface that declares it, or ``None``
            for a file-level constant.
    """

    type_name: str
    name: str
    value: str
    scope: str | None = None


def parse_imports(prepared_source: str, readable_source: str) -> list[ImportDirective]:
    """Return every import statement in source order.

    ``prepared_source`` has comments stripped and strings masked, so an import
    inside a comment or a string is not seen. ``readable_source`` is the same file
    with strings kept. The path is read from it at the same offsets.
    """
    if len(prepared_source) != len(readable_source):
        return []
    directives: list[ImportDirective] = []
    for match in _IMPORT.finditer(prepared_source):
        body = match.group("body")
        quote = re.search(r"[\"']", body)
        if quote is None:
            continue
        close = body.find(quote.group(), quote.end())
        if close == -1:
            continue
        start = match.start("body")
        path = readable_source[start + quote.end() : start + close]
        directive = _directive(path, body[: quote.start()].strip(), body[close + 1 :].strip())
        if directive is not None:
            directives.append(directive)
    return directives


def _directive(path: str, before: str, after: str) -> ImportDirective | None:
    """Build a directive from the text on each side of the path string."""
    if not path.strip():
        return None
    if not before:
        if not after:
            return ImportDirective(path=path)
        if _NAMESPACE_AFTER.fullmatch(after):
            return ImportDirective(path=path, namespace=True)
        return None
    if after:
        return None
    if _NAMESPACE_BEFORE.fullmatch(before):
        return ImportDirective(path=path, namespace=True)
    named = _NAMED.fullmatch(before)
    if named is None:
        return None
    symbols: list[tuple[str, str]] = []
    for item in named.group("names").split(","):
        if not item.strip():
            continue
        symbol = _SYMBOL.fullmatch(item.strip())
        if symbol is None:
            return None
        symbols.append((symbol.group("name"), symbol.group("alias") or symbol.group("name")))
    return ImportDirective(path=path, symbols=tuple(symbols))


def constant_declarations(prepared_source: str) -> list[ConstantDeclaration]:
    """Return every ``constant`` or ``immutable`` declaration that has a value."""
    scopes = _scopes(prepared_source)
    declarations: list[ConstantDeclaration] = []
    for match in _CONSTANT.finditer(prepared_source):
        modifiers = match.group("modifiers").split()
        if "constant" not in modifiers and "immutable" not in modifiers:
            continue
        scope = next(
            (name for start, end, name in scopes if start < match.start() < end),
            None,
        )
        declarations.append(
            ConstantDeclaration(
                type_name=" ".join(match.group("type").split()),
                name=match.group("name"),
                value=" ".join(match.group("value").split()),
                scope=scope,
            )
        )
    return declarations


def _scopes(source: str) -> list[tuple[int, int, str]]:
    """``(open brace, close brace, name)`` for each contract, library and interface."""
    scopes: list[tuple[int, int, str]] = []
    for match in _SCOPE.finditer(source):
        open_index = match.end() - 1
        close = matching_close(source, open_index)
        if close is not None:
            scopes.append((open_index, close, match.group("name")))
    return scopes


def resolve_relative_import(importing_file: Path, import_path: str) -> Path | None:
    """Return the file a relative import names, or ``None``.

    ``None`` is returned for a path that does not start with ``./`` or ``../``, for
    a path that does not end with ``.sol``, and for a path that names no existing
    file.
    """
    if not import_path.startswith(("./", "../")) or not import_path.endswith(".sol"):
        return None
    target = Path(os.path.normpath(importing_file.parent / import_path))
    return target if target.is_file() else None


def render_declarations(declarations: list[ConstantDeclaration]) -> str:
    """Write declarations as Solidity statements, one to a line."""
    return "".join(
        f"{item.type_name} constant {item.name} = {item.value};\n" for item in declarations
    )


def imported_constants(
    file_path: Path,
    prepared_source: str,
    readable_source: str,
) -> list[ConstantDeclaration]:
    """Return the constants that the imports of ``file_path`` make visible.

    Each constant appears once, under the name the scanned file sees. Order follows
    the import statements. A constant inside an imported contract or library keeps
    its ``scope``.
    """
    origin = Path(os.path.normpath(file_path))
    collector = _Collector(origin)
    visible: list[ConstantDeclaration] = []
    for directive in parse_imports(prepared_source, readable_source):
        visible.extend(collector.visible(origin, directive, depth=1))
    return list(dict.fromkeys(visible))


def imported_constant_source(file_path: Path, prepared_source: str, readable_source: str) -> str:
    """Return the visible imported constants as Solidity declarations.

    The scanner's finders read this text the way they read declarations in the
    scanned file itself.
    """
    return render_declarations(imported_constants(file_path, prepared_source, readable_source))


@dataclass(frozen=True)
class _ParsedFile:
    directives: tuple[ImportDirective, ...]
    declarations: tuple[ConstantDeclaration, ...]


class _Collector:
    """Walks the import graph from one scanned file, within the two limits."""

    def __init__(self, origin: Path) -> None:
        self._parsed: dict[Path, _ParsedFile | None] = {}
        self._exports: dict[Path, tuple[ConstantDeclaration, ...]] = {}
        self._in_progress: set[Path] = {origin}

    def visible(
        self,
        importing_file: Path,
        directive: ImportDirective,
        *,
        depth: int,
    ) -> list[ConstantDeclaration]:
        """Constants that ``directive``, written in ``importing_file``, makes visible."""
        if directive.namespace or depth > MAX_IMPORT_DEPTH:
            return []
        target = resolve_relative_import(importing_file, directive.path)
        if target is None:
            return []
        exported = self._exported(target, depth)
        if directive.symbols is None:
            return list(exported)
        selected: list[ConstantDeclaration] = []
        for original, local in directive.symbols:
            for declaration in exported:
                if declaration.scope is None and declaration.name == original:
                    selected.append(replace(declaration, name=local))
                elif declaration.scope == original:
                    selected.append(replace(declaration, scope=local))
        return selected

    def _exported(self, path: Path, depth: int) -> tuple[ConstantDeclaration, ...]:
        """Everything a plain ``import "path";`` would make visible."""
        if path in self._exports:
            return self._exports[path]
        if path in self._in_progress:
            return ()
        parsed = self._parse(path)
        if parsed is None:
            return ()
        self._in_progress.add(path)
        exported = list(parsed.declarations)
        for directive in parsed.directives:
            exported.extend(self.visible(path, directive, depth=depth + 1))
        self._in_progress.discard(path)
        result = tuple(dict.fromkeys(exported))
        self._exports[path] = result
        return result

    def _parse(self, path: Path) -> _ParsedFile | None:
        """Read and parse ``path`` once. ``None`` when unreadable or past the file limit."""
        if path in self._parsed:
            return self._parsed[path]
        if len(self._parsed) >= MAX_IMPORTED_FILES:
            return None
        parsed: _ParsedFile | None
        try:
            if path.stat().st_size > MAX_IMPORTED_FILE_BYTES:
                raise OSError("imported file is too large")
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            parsed = None
        else:
            prepared = prepare_source_for_scan(source)
            parsed = _ParsedFile(
                directives=tuple(parse_imports(prepared, strip_solidity_comments(source))),
                declarations=tuple(constant_declarations(prepared)),
            )
        self._parsed[path] = parsed
        return parsed
