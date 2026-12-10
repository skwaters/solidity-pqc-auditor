// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ModexpCheck {
    function raise() external view returns (bool ok) {
        (ok, ) = address(0x05).staticcall("");
        return ok;
    }

    function ignoredAddress() external pure returns (string memory) {
        return "staticcall 0x05";
    }
}
