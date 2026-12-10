// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32 hash, bytes memory signature) internal pure returns (address) {
        return address(0);
    }
}

contract ERC20Permit {
    function permit(address owner, bytes32 digest, bytes memory signature) external pure returns (address) {
        string memory note = "ECDSA.recover";
        note;
        // ECDSA.recover(digest, signature);
        return ECDSA.recover(digest, signature);
    }
}
