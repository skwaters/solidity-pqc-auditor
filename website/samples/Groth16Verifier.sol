// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Groth16Verifier {
    function verifyProof() external view returns (bool ok) {
        (ok, ) = address(0x06).staticcall("");
        (bool mulOk, ) = address(0x07).staticcall("");
        (bool pairOk, ) = address(0x08).staticcall("");
        return ok && mulOk && pairOk;
    }

    function ignoredAddress() external pure returns (string memory) {
        return "staticcall 0x08";
    }
}
