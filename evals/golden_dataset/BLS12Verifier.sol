// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BLS12Verifier {
    function verifyPairing() external view returns (bool ok) {
        (ok, ) = address(0x0b).staticcall("");
        (bool mapOk, ) = address(0x10).staticcall("");
        return ok && mapOk;
    }

    function ignoredAddress() external pure returns (string memory) {
        return "staticcall 0x0b";
    }
}
