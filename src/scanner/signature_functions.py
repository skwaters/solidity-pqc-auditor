"""Functions that ask another contract to check a signature, with their selectors.

A caller can reach one of these without writing its name as a member call: by
storing the selector in memory in assembly, by passing the selector to
``abi.encodeWithSelector``, or by passing the signature string to
``abi.encodeWithSignature``. The table here lets those forms be recognised.

Each selector is the first four bytes of the Keccak-256 hash of the signature.
The tests recompute every one. Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass

ERC1271_PATTERN = "isValidSignature"
ERC20_PERMIT_PATTERN = "permit"
ERC721_PERMIT_PATTERN = "ERC721.permit"
PERMIT2_PATTERN = "Permit2."
ERC4337_ACCOUNT_PATTERN = "validateUserOp"
ERC4337_PAYMASTER_PATTERN = "validatePaymasterUserOp"
ERC4337_AGGREGATOR_PATTERN = "validateSignatures"

_PERMIT2_SINGLE = "((address,uint256),uint256,uint256),(address,uint256),address"
_PERMIT2_BATCH = "((address,uint256)[],uint256,uint256),(address,uint256)[],address"
# The ERC-4337 user operation: ``UserOperation`` of EntryPoint v0.6, and
# ``PackedUserOperation`` of v0.7 and later.
_USER_OPERATION_V06 = (
    "(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"
)
_USER_OPERATION_V07 = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"


@dataclass(frozen=True)
class SignatureFunction:
    """One externally verified signature function.

    Attributes:
        signature: Canonical signature, as hashed for the selector.
        selector: The four-byte selector as an integer.
        pattern: The ``matched_pattern`` label reported for a call.
    """

    signature: str
    selector: int
    pattern: str


SIGNATURE_FUNCTIONS: tuple[SignatureFunction, ...] = (
    SignatureFunction("isValidSignature(bytes32,bytes)", 0x1626BA7E, ERC1271_PATTERN),
    # ERC-2612.
    SignatureFunction(
        "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
        0xD505ACCF,
        ERC20_PERMIT_PATTERN,
    ),
    # DAI-style.
    SignatureFunction(
        "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)",
        0x8FCBAF0C,
        ERC20_PERMIT_PATTERN,
    ),
    # Uniswap v3 position permit.
    SignatureFunction(
        "permit(address,uint256,uint256,uint8,bytes32,bytes32)",
        0x7AC2FF7B,
        ERC721_PERMIT_PATTERN,
    ),
    # Permit2 allowance permits, single and batch.
    SignatureFunction(
        "permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)",
        0x2B67B570,
        PERMIT2_PATTERN,
    ),
    SignatureFunction(
        "permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)",
        0x2A2D80D1,
        PERMIT2_PATTERN,
    ),
    # Permit2 signature transfers, single and batch, without and with a witness.
    SignatureFunction(f"permitTransferFrom({_PERMIT2_SINGLE},bytes)", 0x30F28B7A, PERMIT2_PATTERN),
    SignatureFunction(f"permitTransferFrom({_PERMIT2_BATCH},bytes)", 0xEDD9444B, PERMIT2_PATTERN),
    SignatureFunction(
        f"permitWitnessTransferFrom({_PERMIT2_SINGLE},bytes32,string,bytes)",
        0x137C29FE,
        PERMIT2_PATTERN,
    ),
    SignatureFunction(
        f"permitWitnessTransferFrom({_PERMIT2_BATCH},bytes32,string,bytes)",
        0xFE8EC1A7,
        PERMIT2_PATTERN,
    ),
    # ERC-4337: the account approves a user operation, v0.6 then v0.7 and later.
    SignatureFunction(
        f"validateUserOp({_USER_OPERATION_V06},bytes32,uint256)",
        0x3A871CDD,
        ERC4337_ACCOUNT_PATTERN,
    ),
    SignatureFunction(
        f"validateUserOp({_USER_OPERATION_V07},bytes32,uint256)",
        0x19822F7C,
        ERC4337_ACCOUNT_PATTERN,
    ),
    # ERC-4337: the paymaster approves paying for one.
    SignatureFunction(
        f"validatePaymasterUserOp({_USER_OPERATION_V06},bytes32,uint256)",
        0xF465C77E,
        ERC4337_PAYMASTER_PATTERN,
    ),
    SignatureFunction(
        f"validatePaymasterUserOp({_USER_OPERATION_V07},bytes32,uint256)",
        0x52B7512C,
        ERC4337_PAYMASTER_PATTERN,
    ),
    # ERC-4337: an aggregator checks the signatures of several at once.
    SignatureFunction(
        f"validateSignatures({_USER_OPERATION_V06}[],bytes)",
        0xE3563A4F,
        ERC4337_AGGREGATOR_PATTERN,
    ),
    SignatureFunction(
        f"validateSignatures({_USER_OPERATION_V07}[],bytes)",
        0x2DD81133,
        ERC4337_AGGREGATOR_PATTERN,
    ),
)

PATTERN_BY_SELECTOR: dict[int, str] = {
    function.selector: function.pattern for function in SIGNATURE_FUNCTIONS
}
PATTERN_BY_SIGNATURE: dict[str, str] = {
    function.signature: function.pattern for function in SIGNATURE_FUNCTIONS
}


def pattern_for_signature(text: str) -> str | None:
    """Return the pattern for a signature string, ignoring whitespace inside it."""
    return PATTERN_BY_SIGNATURE.get("".join(text.split()))
