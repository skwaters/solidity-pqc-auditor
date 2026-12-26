"""Scan a set of Solidity sources that is held in memory.

A deployed contract's verified source is a set of named sources, the compiler's
"source units", that import each other:

    {"src/Token.sol": "...", "src/lib/Constants.sol": "...", "lib/solmate/src/..."}

The names are chosen by whoever published the set. This module scans every
Solidity source in such a set and follows imports inside the set only. Nothing is
read from or written to disk, so a name cannot choose a place on this machine.

How an import is resolved:

* A path that starts with ``./`` or ``../`` is joined to the directory of the
  importing source's name, as for a file on disk.
* Any other path is looked up by name. The compiler remappings that came with the
  set are applied first, the one with the longest matching context and then the
  longest matching prefix, as the compiler chooses. When the remapped name is not
  in the set, the path as written is tried.
* A path that does not end with ``.sol``, or that names no source in the set, is
  not followed.

The limits of ``scanner.imports`` on depth and on sources read per scanned source
apply. Each source is parsed once for the whole set.

Standard library only.
"""

from __future__ import annotations

import posixpath
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from scanner.imports import (
    MAX_IMPORTED_FILE_BYTES,
    ParsedSource,
    collect_imported_constants,
    parse_source,
    render_declarations,
)
from scanner.limits import (
    MAX_REMAPPINGS,
    MAX_SOURCE_CHARS,
    MAX_SOURCE_NAME_CHARS,
    MAX_SOURCE_SET_CHARS,
    MAX_SOURCE_SET_FILES,
    ScanLimitError,
)
from scanner.signer_support import assess_signer_support_in_set, forwards_unknown_calls
from scanner.sink_scanner import scan_solidity_source

SOLIDITY_SUFFIX = ".sol"


@dataclass(frozen=True)
class Remapping:
    """One compiler remapping, written ``context:prefix=target``.

    An import path that starts with ``prefix``, in a source whose name starts with
    ``context``, is read with ``prefix`` replaced by ``target``.
    """

    context: str
    prefix: str
    target: str


def parse_remapping(text: str) -> Remapping | None:
    """Read one remapping, or return ``None`` when the text is not one.

    The prefix must not be empty. The context and the target may be.
    """
    if len(text) > MAX_SOURCE_NAME_CHARS:
        return None
    left, equals, target = text.partition("=")
    if not equals:
        return None
    context, colon, prefix = left.partition(":")
    if not colon:
        context, prefix = "", left
    if not prefix:
        return None
    return Remapping(context=context, prefix=prefix, target=target)


def parse_remappings(texts: Sequence[str]) -> tuple[Remapping, ...]:
    """Read remappings, skipping any that is malformed. At most ``MAX_REMAPPINGS`` are kept."""
    kept: list[Remapping] = []
    for text in texts:
        if len(kept) >= MAX_REMAPPINGS:
            break
        remapping = parse_remapping(text)
        if remapping is not None:
            kept.append(remapping)
    return tuple(kept)


def remap_import(importing_name: str, import_path: str, remappings: Sequence[Remapping]) -> str:
    """Apply the remapping the compiler would choose for an import, if there is one.

    Among the remappings whose context starts the importing source's name and whose
    prefix starts the import path, the longest context wins, then the longest
    prefix, then the one listed last.
    """
    chosen: Remapping | None = None
    for remapping in remappings:
        if not importing_name.startswith(remapping.context):
            continue
        if not import_path.startswith(remapping.prefix):
            continue
        if chosen is None or (len(remapping.context), len(remapping.prefix)) >= (
            len(chosen.context),
            len(chosen.prefix),
        ):
            chosen = remapping
    if chosen is None:
        return import_path
    return chosen.target + import_path[len(chosen.prefix) :]


def resolve_set_import(
    importing_name: str,
    import_path: str,
    names: Collection[str],
    remappings: Sequence[Remapping] = (),
) -> str | None:
    """Return the name of the source in the set that an import names, or ``None``."""
    if not import_path.endswith(SOLIDITY_SUFFIX):
        return None
    if import_path.startswith(("./", "../")):
        joined = posixpath.join(posixpath.dirname(importing_name), import_path)
        candidates = [posixpath.normpath(joined)]
    else:
        candidates = [remap_import(importing_name, import_path, remappings), import_path]
    return next((candidate for candidate in candidates if candidate in names), None)


@dataclass(frozen=True)
class Reach:
    """The sources one source brings in through its imports.

    Attributes:
        names: The starting source and every source reached from it by following
            import statements of any form, to any depth.
        unresolved: How many import statements in those sources name no Solidity
            source in the set. When it is not zero, ``names`` may be incomplete.
    """

    names: frozenset[str]
    unresolved: int


def reachable_sources(
    sources: Mapping[str, str], start: str, remappings: Sequence[str] = ()
) -> Reach:
    """Return the sources that ``start`` imports, directly or through other sources.

    A published set often holds more than one contract was compiled from: copies of
    a library under two names, or files no contract in it uses. The sources reached
    from the one that declares the contract are the ones its code can come from.

    Raises:
        ValueError: ``start`` is not a Solidity source in the set.
    """
    if start not in sources or not start.endswith(SOLIDITY_SUFFIX):
        raise ValueError("the starting source is not a Solidity source in the set")
    rules = parse_remappings(remappings)
    reached = {start}
    waiting = [start]
    unresolved = 0
    while waiting:
        name = waiting.pop()
        text = sources[name].replace("\r\n", "\n").replace("\r", "\n")
        for directive in parse_source(text).directives:
            target = resolve_set_import(name, directive.path, sources, rules)
            if target is None:
                unresolved += 1
            elif target not in reached:
                reached.add(target)
                waiting.append(target)
    return Reach(names=frozenset(reached), unresolved=unresolved)


def check_untrusted_source_set(sources: Mapping[str, str]) -> None:
    """Raise unless a set from an untrusted caller is within the stated limits.

    Raises:
        ScanLimitError: The set is empty or holds no Solidity source, holds too many
            sources or too many characters, one source is longer than the limit for
            a single source, or a name is empty, too long, or holds a control,
            formatting or unpaired surrogate character. The message never repeats a
            name or any source text.
    """
    if not sources:
        raise ScanLimitError("the set holds no source")
    if len(sources) > MAX_SOURCE_SET_FILES:
        raise ScanLimitError(f"the set holds more than {MAX_SOURCE_SET_FILES} sources")
    total = 0
    for name, text in sources.items():
        if not name or len(name) > MAX_SOURCE_NAME_CHARS:
            raise ScanLimitError(f"a source name must hold 1 to {MAX_SOURCE_NAME_CHARS} characters")
        if any(unicodedata.category(character).startswith("C") for character in name):
            raise ScanLimitError("a source name holds characters that are not allowed in a name")
        if len(text) > MAX_SOURCE_CHARS:
            raise ScanLimitError(f"a source is longer than {MAX_SOURCE_CHARS} characters")
        total += len(text)
        if total > MAX_SOURCE_SET_CHARS:
            raise ScanLimitError(
                f"the sources hold more than {MAX_SOURCE_SET_CHARS} characters together"
            )
    if not any(name.endswith(SOLIDITY_SUFFIX) for name in sources):
        raise ScanLimitError("the set holds no Solidity source")


@dataclass(frozen=True)
class DeployedSetScan:
    """The findings of a deployed contract's sources, answered from its entry points.

    Attributes:
        findings: The findings, as ``scan_solidity_source_set`` gives them.
        contract_found: ``False`` when the signer answers needed the contract's
            entry points and no scanned source declares a contract of that name.
            The answers are then those of each source on its own.
        forwards_calls: ``True`` when a fallback function of the contract hands
            the calls it does not recognise to other code with ``delegatecall``
            (``scanner.signer_support.forwards_unknown_calls``). The findings are
            then those of the forwarding contract and not of the code it runs.
            ``False`` also when no scanned source declares the contract.
    """

    findings: list[dict[str, str | int]]
    contract_found: bool
    forwards_calls: bool = False


def scan_deployed_source_set(
    sources: Mapping[str, str],
    contract_name: str,
    *,
    window_size: int = 15,
    remappings: Sequence[str] = (),
    max_findings: int | None = None,
    max_context_chars: int | None = None,
    max_imported_chars: int | None = None,
) -> DeployedSetScan:
    """Scan the sources of one deployed contract and answer signer support from it.

    The findings are those of ``scan_solidity_source_set``. Their signer answers
    come from ``scanner.signer_support.assess_signer_support_in_set``: calls are
    followed across the sources, and only the functions of ``contract_name`` and
    of the contracts it inherits count as entry points.

    Raises:
        ScanLimitError: A limit was passed. The scan stops there.
    """
    findings, prepared = _scan_set(
        sources, window_size, remappings, max_findings, max_context_chars, max_imported_chars
    )
    by_source: dict[str, list[dict[str, str | int]]] = {}
    for finding in findings:
        by_source.setdefault(str(finding["file_path"]), []).append(finding)
    answers = assess_signer_support_in_set(
        prepared,
        {
            name: [(int(item["line_number"]) - 1, str(item["matched_pattern"])) for item in found]
            for name, found in by_source.items()
        },
        contract_name,
    )
    forwards = forwards_unknown_calls(prepared, contract_name)
    if answers is None:
        return DeployedSetScan(findings=findings, contract_found=False, forwards_calls=forwards)
    for name, found in by_source.items():
        for finding, answer in zip(found, answers[name], strict=True):
            finding["signer_support"] = answer.support
            finding["signer_note"] = answer.note
            finding["signer_order"] = answer.order
            finding["expected_signer"] = answer.expected_signer
            finding["signature_form"] = answer.signature_form
            finding["key_check_note"] = answer.key_note
            finding["key_check_call"] = answer.key_call
    return DeployedSetScan(findings=findings, contract_found=True, forwards_calls=forwards)


def scan_solidity_source_set(
    sources: Mapping[str, str],
    *,
    window_size: int = 15,
    remappings: Sequence[str] = (),
    max_findings: int | None = None,
    max_context_chars: int | None = None,
    max_imported_chars: int | None = None,
) -> list[dict[str, str | int]]:
    """Scan every Solidity source of a set, following imports inside the set.

    The signer answer of each finding is that of its source on its own. Use
    ``scan_deployed_source_set`` to answer from one contract's entry points.

    Args:
        sources: Source name to source text. Only names that end with ``.sol`` are
            scanned and followed.
        window_size: Number of lines of context before and after each match.
        remappings: The compiler remappings that came with the set, as written.
        max_findings: Most findings to report for the whole set, or ``None``.
        max_context_chars: Most characters of sink lines and context windows to
            report for the whole set, or ``None``.
        max_imported_chars: Most characters of imported constant declarations to
            read for the whole set, or ``None``.

    Returns:
        The findings of every source, in name order and then line order. Each
        ``file_path`` is the source's name as given.

    Raises:
        ScanLimitError: A limit was passed. The scan stops there.
    """
    findings, _prepared = _scan_set(
        sources, window_size, remappings, max_findings, max_context_chars, max_imported_chars
    )
    return findings


def _scan_set(
    sources: Mapping[str, str],
    window_size: int,
    remappings: Sequence[str],
    max_findings: int | None,
    max_context_chars: int | None,
    max_imported_chars: int | None,
) -> tuple[list[dict[str, str | int]], dict[str, str]]:
    """Scan a set. Returns the findings and the prepared text of each scanned source."""
    texts = {
        name: text.replace("\r\n", "\n").replace("\r", "\n")
        for name, text in sources.items()
        if name.endswith(SOLIDITY_SUFFIX)
    }
    rules = parse_remappings(remappings)
    parsed: dict[str, ParsedSource | None] = {}
    prepared_sources: dict[str, str] = {}
    imported_chars = 0
    context_chars = 0
    findings: list[dict[str, str | int]] = []

    def resolve(importing_name: str, import_path: str) -> str | None:
        return resolve_set_import(importing_name, import_path, texts, rules)

    def load(name: str) -> str | None:
        text = texts[name]
        return text if len(text) <= MAX_IMPORTED_FILE_BYTES else None

    for name in sorted(texts):

        def imported(prepared: str, readable: str, origin: str = name) -> str:
            nonlocal imported_chars
            prepared_sources[origin] = prepared
            declarations = render_declarations(
                collect_imported_constants(origin, prepared, readable, resolve, load, parsed)
            )
            imported_chars += len(declarations)
            if max_imported_chars is not None and imported_chars > max_imported_chars:
                raise ScanLimitError(
                    f"imports make more than {max_imported_chars} characters of constants visible"
                )
            return declarations

        found = scan_solidity_source(
            texts[name],
            file_path=name,
            window_size=window_size,
            imported_for=imported,
            max_findings=max_findings,
            max_context_chars=max_context_chars,
        )
        findings.extend(found)
        if max_findings is not None and len(findings) > max_findings:
            raise ScanLimitError(f"more than {max_findings} findings")
        context_chars += sum(
            len(str(item["sink_line"])) + len(str(item["context_window"])) for item in found
        )
        if max_context_chars is not None and context_chars > max_context_chars:
            raise ScanLimitError(
                f"findings quote more than {max_context_chars} characters of source"
            )
    return findings, prepared_sources
