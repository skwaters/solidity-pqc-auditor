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

The walk itself does not depend on a disk. ``collect_imported_constants`` takes a
function that resolves an import to a key and a function that loads the source for a
key, so the same rules apply to a set of sources held in memory (see
``scanner.source_set``).
"""

from __future__ import annotations

import os
import re
from bisect import bisect_right
from collections.abc import Callable, Hashable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Generic, TypeVar

from scanner.brackets import matching_close
from scanner.lexer import prepare_source_for_scan, strip_solidity_comments
from scanner.statements import statements

MAX_IMPORT_DEPTH = 8
MAX_IMPORTED_FILES = 64
MAX_IMPORTED_FILE_BYTES = 1_000_000

Key = TypeVar("Key", bound=Hashable)
"""What names one source: a ``Path`` on disk, or a source name in a set."""

_IMPORT_HEAD = re.compile(r"(?<![.\w$])import\b")
_NAMED = re.compile(r"\{(?P<names>[^{}]*)\}\s*from")
_NAMESPACE_BEFORE = re.compile(r"\*\s*as\s+[A-Za-z_$][\w$]*\s+from")
_NAMESPACE_AFTER = re.compile(r"as\s+[A-Za-z_$][\w$]*")
_SYMBOL = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)(?:\s+as\s+(?P<alias>[A-Za-z_$][\w$]*))?")
# A declaration runs from this head to the next ``;``, with no brace in between.
_CONSTANT_HEAD = re.compile(
    r"(?<![.\w$])(?P<type>address(?:\s+payable)?|uint\d*|bytes\d+)\s+"
    r"(?P<modifiers>(?:(?:public|private|internal|constant|immutable)\s+)+)"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*="
)
# A scope runs from this head to the next ``{``, with no ``}`` or ``;`` in between.
_SCOPE_HEAD = re.compile(r"(?<![.\w$])(?:contract|library|interface)\s+(?P<name>[A-Za-z_$][\w$]*)")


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
    found = statements(
        prepared_source,
        _IMPORT_HEAD,
        stop_characters=";",
        terminator=";",
        allow_empty_body=True,
    )
    for statement in found:
        start = statement.body_start
        body = prepared_source[start : statement.body_end]
        quote = re.search(r"[\"']", body)
        if quote is None:
            continue
        close = body.find(quote.group(), quote.end())
        if close == -1:
            continue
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
    scope_starts = [start for start, _, _ in scopes]
    declarations: list[ConstantDeclaration] = []
    found = statements(
        prepared_source,
        _CONSTANT_HEAD,
        stop_characters=";{}",
        terminator=";",
        allow_empty_body=False,
    )
    for statement in found:
        match = statement.head
        modifiers = match.group("modifiers").split()
        if "constant" not in modifiers and "immutable" not in modifiers:
            continue
        declarations.append(
            ConstantDeclaration(
                type_name=" ".join(match.group("type").split()),
                name=match.group("name"),
                value=" ".join(prepared_source[statement.body_start : statement.body_end].split()),
                scope=_scope_at(scopes, scope_starts, match.start()),
            )
        )
    return declarations


def _scope_at(
    scopes: list[tuple[int, int, str]], scope_starts: list[int], offset: int
) -> str | None:
    """Name of the scope whose braces enclose ``offset``, if one does."""
    index = bisect_right(scope_starts, offset - 1) - 1
    if index < 0:
        return None
    start, end, name = scopes[index]
    return name if start < offset < end else None


def _scopes(source: str) -> list[tuple[int, int, str]]:
    """``(open brace, close brace, name)`` for each contract, library and interface.

    Scopes are in source order and do not overlap: a header found inside a scope's
    braces belongs to that scope. A scope whose brace never closes is left out.
    """
    scopes: list[tuple[int, int, str]] = []
    covered_until = -1
    found = statements(
        source,
        _SCOPE_HEAD,
        stop_characters="{};",
        terminator="{",
        allow_empty_body=True,
    )
    for statement in found:
        open_index = statement.body_end
        if open_index < covered_until:
            continue
        close = matching_close(source, open_index)
        if close is not None:
            scopes.append((open_index, close, statement.head.group("name")))
            covered_until = close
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
    return collect_imported_constants(
        origin, prepared_source, readable_source, resolve_relative_import, _read_file
    )


def collect_imported_constants(
    origin: Key,
    prepared_source: str,
    readable_source: str,
    resolve: Callable[[Key, str], Key | None],
    load: Callable[[Key], str | None],
    parsed: dict[Key, ParsedSource | None] | None = None,
) -> list[ConstantDeclaration]:
    """Return the constants that the imports of the source ``origin`` make visible.

    Args:
        origin: The key of the scanned source.
        prepared_source: Its text, prepared for scanning.
        readable_source: Its text with comments removed and strings kept.
        resolve: Given the key of an importing source and an import path, returns
            the key of the imported source, or ``None`` when it is not followed.
        load: Returns the text of a source, or ``None`` when it cannot be used.
        parsed: Sources already parsed, by key. Pass one dictionary for every
            source of a set so each is parsed once. It is added to.
    """
    collector = _Collector(origin, resolve, load, {} if parsed is None else parsed)
    visible: list[ConstantDeclaration] = []
    for directive in parse_imports(prepared_source, readable_source):
        visible.extend(collector.visible(origin, directive, depth=1))
    return list(dict.fromkeys(visible))


def _read_file(path: Path) -> str | None:
    """The text of a file on disk, or ``None`` when it is unreadable or too large."""
    try:
        if path.stat().st_size > MAX_IMPORTED_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def imported_constant_source(file_path: Path, prepared_source: str, readable_source: str) -> str:
    """Return the visible imported constants as Solidity declarations.

    The scanner's finders read this text the way they read declarations in the
    scanned file itself.
    """
    return render_declarations(imported_constants(file_path, prepared_source, readable_source))


@dataclass(frozen=True)
class ParsedSource:
    """The imports and the constant declarations of one source."""

    directives: tuple[ImportDirective, ...]
    declarations: tuple[ConstantDeclaration, ...]


def parse_source(source: str) -> ParsedSource:
    """Read the imports and constant declarations of one source."""
    prepared = prepare_source_for_scan(source)
    return ParsedSource(
        directives=tuple(parse_imports(prepared, strip_solidity_comments(source))),
        declarations=tuple(constant_declarations(prepared)),
    )


class _Collector(Generic[Key]):
    """Walks the import graph from one scanned source, within the two limits."""

    def __init__(
        self,
        origin: Key,
        resolve: Callable[[Key, str], Key | None],
        load: Callable[[Key], str | None],
        parsed: dict[Key, ParsedSource | None],
    ) -> None:
        self._resolve = resolve
        self._load = load
        # May be shared with the walks from other sources, so it does not count
        # what this walk has read. ``_read`` does.
        self._parsed = parsed
        self._read: set[Key] = set()
        self._exports: dict[Key, tuple[ConstantDeclaration, ...]] = {}
        self._in_progress: set[Key] = {origin}

    def visible(
        self,
        importing_file: Key,
        directive: ImportDirective,
        *,
        depth: int,
    ) -> list[ConstantDeclaration]:
        """Constants that ``directive``, written in ``importing_file``, makes visible."""
        if directive.namespace or depth > MAX_IMPORT_DEPTH:
            return []
        target = self._resolve(importing_file, directive.path)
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

    def _exported(self, path: Key, depth: int) -> tuple[ConstantDeclaration, ...]:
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

    def _parse(self, path: Key) -> ParsedSource | None:
        """Parse ``path`` once. ``None`` when unusable or past the limit on files read."""
        if path not in self._read:
            if len(self._read) >= MAX_IMPORTED_FILES:
                return None
            self._read.add(path)
        if path in self._parsed:
            return self._parsed[path]
        source = self._load(path)
        parsed = None if source is None else parse_source(source)
        self._parsed[path] = parsed
        return parsed
