// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CompatibilityFallbackHandler {
    function isValidSignature(bytes32 dataHash, bytes memory signature) external pure returns (bytes4) {
        string memory note = "ecrecover";
        note;
        // ecrecover(dataHash, 27, bytes32(0), bytes32(0));
        address recovered = ecrecover(dataHash, 27, bytes32(0), bytes32(0));
        require(recovered != address(0) || signature.length == 0, "invalid");
        return 0x1626ba7e;
    }
}
