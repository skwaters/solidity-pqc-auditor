// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library SignatureChecker {
    function isValidSignatureNow(
        address signer,
        bytes32 hash,
        bytes memory signature
    ) internal pure returns (bool) {
        return signer != address(0) && hash != bytes32(0) && signature.length > 0;
    }
}

contract PermitGate {
    function allowed(
        address signer,
        bytes32 hash,
        bytes memory signature
    ) external pure returns (bool) {
        return SignatureChecker.isValidSignatureNow(signer, hash, signature);
    }

    function ignoredName() external pure returns (string memory) {
        return "SignatureChecker.isValidSignatureNow";
    }

    function ignoredComment() external pure returns (uint256) {
        // SignatureChecker.isValidSignatureNow is named here and is not a call.
        return 1;
    }
}
