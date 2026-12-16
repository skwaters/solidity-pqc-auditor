"""Scan a deployed contract by its address.

The contract's verified source is fetched (see ``deployed.sourcify``) and scanned
in memory as a set of sources (see ``scanner.source_set``). When the contract is a
proxy, each implementation Sourcify names is fetched and scanned too, one level
deep: the code a proxy runs is its implementation's.

Sourcify does not name an implementation for every contract that runs other
code. Each scanned contract therefore also says whether its own fallback
function hands calls on with ``delegatecall`` (``ScannedContract.forwards_calls``),
and ``DeployedScan.forwards_to_unscanned_code`` says whether such code was left
unscanned.

Only the deterministic scanner runs. No model call is made here.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from deployed.sourcify import (
    DeployedSourceError,
    NotVerifiedError,
    Reply,
    RequestFailedError,
    VerifiedContract,
    check_address,
    check_chain_id,
    fetch_verified_contract,
    http_get,
)
from pipeline.audit import PipelineError, sink_to_scan_only_finding
from scanner.limits import (
    MAX_SET_IMPORTED_CHARS,
    MAX_UNTRUSTED_CONTEXT_CHARS,
    MAX_UNTRUSTED_FINDINGS,
    MAX_WINDOW_SIZE,
    ScanLimitError,
)
from scanner.signer_support import NOT_REACHED
from scanner.source_set import reachable_sources, scan_deployed_source_set
from schemas.audit_schema import AuditReport, CryptographicFinding

NOT_VERIFIED = "not verified on Sourcify"
NOT_USABLE = "its verified source cannot be used"
FORWARDS_NOTE = (
    "A fallback function here hands the calls it does not recognise to other code with "
    "delegatecall, and that code was not scanned. The sinks listed are those of the contracts "
    "named above only, so a signature check may run that is not among them."
)


@dataclass(frozen=True)
class ScannedContract:
    """One fetched contract and the sinks the scanner reports in its sources.

    Attributes:
        contract: The fetched contract.
        role: Whether it is the contract that was asked for or an implementation.
        sinks: The scanner's findings.
        sources_scanned: How many of the contract's sources were scanned.
        unresolved_imports: How many import statements, in the sources reached from
            the one that declares the contract, name no source in the set. When it
            is zero only the reached sources were scanned. Otherwise every source
            was, because a source the contract uses may not have been reached.
        entry_points_found: ``False`` when the signer answers needed the
            contract's own functions and no scanned source declares a contract
            of its name. Each answer is then for one source on its own.
        forwards_calls: ``True`` when a fallback function of the contract hands
            the calls it does not recognise to other code with ``delegatecall``.
    """

    contract: VerifiedContract
    role: Literal["contract", "implementation"]
    sinks: tuple[dict[str, str | int], ...]
    sources_scanned: int
    unresolved_imports: int
    entry_points_found: bool = True
    forwards_calls: bool = False

    @property
    def unreached_sinks(self) -> int:
        """How many sinks no external or public function of the contract reaches."""
        return sum(1 for sink in self.sinks if sink.get("signer_support") == NOT_REACHED)


@dataclass(frozen=True)
class DeployedScan:
    """The result of scanning one address.

    Attributes:
        chain_id: The chain that was asked for.
        address: The address that was asked for, in lowercase.
        scanned: The contract at the address, then each implementation scanned.
        unavailable: Each implementation that was not scanned, with the reason.
    """

    chain_id: int
    address: str
    scanned: tuple[ScannedContract, ...]
    unavailable: tuple[tuple[str, str], ...]

    @property
    def sink_count(self) -> int:
        return sum(len(item.sinks) for item in self.scanned)

    @property
    def forwards_to_unscanned_code(self) -> bool:
        """Whether a scanned contract hands calls to code that was not scanned."""
        return forwards_to_unscanned_code(
            [(item.role, item.forwards_calls) for item in self.scanned], len(self.unavailable)
        )


def forwards_to_unscanned_code(
    scanned: Sequence[tuple[str, bool]], implementations_unscanned: int
) -> bool:
    """Whether calls are handed to code that is among neither kind of implementation.

    Args:
        scanned: The role of each scanned contract and whether it forwards the
            calls it does not recognise, the contract at the address first.
        implementations_unscanned: How many named implementations were not scanned.

    True in two cases. The contract at the address forwards and no
    implementation of it was named, scanned or not, so the code it runs is
    unknown. Or an implementation forwards in its turn: implementations are
    followed one level deep, so the code behind it was not fetched.
    """
    named = implementations_unscanned + sum(1 for role, _ in scanned if role == "implementation")
    for role, forwards in scanned:
        if forwards and (role == "implementation" or named == 0):
            return True
    return False


def scan_verified_contract(
    contract: VerifiedContract,
    role: Literal["contract", "implementation"] = "contract",
    *,
    window_size: int = 15,
) -> ScannedContract:
    """Scan one fetched contract under the limits for untrusted source.

    A published set can hold copies of a file under two names and files the contract
    does not use. Only the sources reached from the one that declares the contract
    are scanned. When an import among them names no source in the set, every
    Solidity source is scanned instead, so that nothing the contract uses is missed.

    The signer answer of each finding is given from the contract's own entry
    points: its external and public functions and those of the contracts it
    inherits, with calls followed across the scanned sources.

    Raises:
        DeployedSourceError: The scan passed a limit on findings, quoted source or
            imported constants.
    """
    reach = reachable_sources(contract.sources, contract.source_name, contract.remappings)
    if reach.unresolved:
        chosen = {name: text for name, text in contract.sources.items() if name.endswith(".sol")}
    else:
        chosen = {name: contract.sources[name] for name in reach.names}
    try:
        scan = scan_deployed_source_set(
            chosen,
            contract.name,
            window_size=window_size,
            remappings=contract.remappings,
            max_findings=MAX_UNTRUSTED_FINDINGS,
            max_context_chars=MAX_UNTRUSTED_CONTEXT_CHARS,
            max_imported_chars=MAX_SET_IMPORTED_CHARS,
        )
    except ScanLimitError as exc:
        raise DeployedSourceError(f"the source of {contract.address} is too large: {exc}") from exc
    return ScannedContract(
        contract=contract,
        role=role,
        sinks=tuple(scan.findings),
        sources_scanned=len(chosen),
        unresolved_imports=reach.unresolved,
        entry_points_found=scan.contract_found,
        forwards_calls=scan.forwards_calls,
    )


def scan_deployed_contract(
    address: str,
    *,
    chain_id: int = 1,
    window_size: int = 15,
    follow_implementations: bool = True,
    get: Callable[[str], Reply] = http_get,
) -> DeployedScan:
    """Fetch and scan the contract at ``address`` and, for a proxy, its implementations.

    Args:
        address: The contract's address.
        chain_id: The chain the contract is on. Ethereum mainnet is 1.
        window_size: Scanner context window radius in lines.
        follow_implementations: Also fetch and scan each implementation of a proxy.
        get: Performs each request. Tests pass a function that makes no network call.

    Raises:
        NotVerifiedError: The contract at ``address`` is not verified on Sourcify.
        RequestFailedError: A request got no answer, for the contract or for an
            implementation. A partial result is not returned.
        DeployedSourceError: The contract at ``address`` cannot be used. An
            implementation that is not verified or cannot be used does not raise:
            it is listed in ``unavailable``.
        PipelineError: ``window_size`` is outside its limits.
    """
    wanted_address = check_address(address)
    wanted_chain = check_chain_id(chain_id)
    if not 0 <= window_size <= MAX_WINDOW_SIZE:
        raise PipelineError(f"window_size must be between 0 and {MAX_WINDOW_SIZE}")

    contract = fetch_verified_contract(wanted_chain, wanted_address, get=get)
    scanned = [scan_verified_contract(contract, window_size=window_size)]
    unavailable: list[tuple[str, str]] = []
    for implementation in contract.implementations if follow_implementations else []:
        try:
            fetched = fetch_verified_contract(wanted_chain, implementation, get=get)
            result = scan_verified_contract(fetched, "implementation", window_size=window_size)
        except NotVerifiedError:
            unavailable.append((implementation, NOT_VERIFIED))
        except RequestFailedError:
            raise
        except DeployedSourceError:
            unavailable.append((implementation, NOT_USABLE))
        else:
            scanned.append(result)
    return DeployedScan(
        chain_id=wanted_chain,
        address=wanted_address,
        scanned=tuple(scanned),
        unavailable=tuple(unavailable),
    )


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _describe(item: ScannedContract) -> str:
    contract = item.contract
    label = "Implementation" if item.role == "implementation" else "Contract"
    kind = " (proxy)" if contract.implementations and item.role == "contract" else ""
    partial = ", bytecode match only" if contract.match == "match" else ""
    if item.unresolved_imports:
        scanned = (
            f"all {item.sources_scanned} Solidity sources scanned because "
            f"{_plural(item.unresolved_imports, 'import')} could not be followed"
        )
    else:
        scanned = f"{item.sources_scanned} used by the contract and scanned"
    unreached = (
        f" ({item.unreached_sinks} in code its functions do not reach)"
        if item.unreached_sinks
        else ""
    )
    not_found = (
        ""
        if item.entry_points_found
        else " Its own functions could not be identified, so each signer answer is for one "
        "source on its own."
    )
    return (
        f"{label} {contract.address} {contract.name}{kind}: "
        f"{_plural(len(contract.sources), 'published source')}, {scanned}, "
        f"{_plural(len(item.sinks), 'sink')}{unreached}{partial}.{not_found}"
    )


def build_address_report(scan: DeployedScan) -> AuditReport:
    """Turn the scan of an address into the usual report.

    Each finding's ``file_path`` is the contract address, a colon, and the name of
    the source the finding is in. The semantic fields are unset, as in every
    scan-only report.
    """
    findings: list[CryptographicFinding] = []
    for item in scan.scanned:
        for sink in item.sinks:
            located = {**sink, "file_path": f"{item.contract.address}:{sink['file_path']}"}
            findings.append(sink_to_scan_only_finding(located))
    parts = [
        f"scan-only: {scan.address} on chain {scan.chain_id}, source from Sourcify; "
        f"{_plural(len(findings), 'cryptographic sink')}; semantic fields unset (OTHER / UNKNOWN).",
        *[_describe(item) for item in scan.scanned],
        *[
            f"Implementation {address} was not scanned: {reason}."
            for address, reason in scan.unavailable
        ],
        *([FORWARDS_NOTE] if scan.forwards_to_unscanned_code else []),
    ]
    return AuditReport(findings=findings, summary=" ".join(parts))


def run_address_audit(
    address: str,
    *,
    chain_id: int = 1,
    window_size: int = 15,
    follow_implementations: bool = True,
    get: Callable[[str], Reply] = http_get,
) -> AuditReport:
    """Fetch, scan and report on the contract at ``address``. See ``scan_deployed_contract``."""
    return build_address_report(
        scan_deployed_contract(
            address,
            chain_id=chain_id,
            window_size=window_size,
            follow_implementations=follow_implementations,
            get=get,
        )
    )
