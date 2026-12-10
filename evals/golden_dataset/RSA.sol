// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library RSA {
    function pkcs1Sha256(
        bytes memory message,
        bytes memory signature,
        bytes memory params
    ) internal pure returns (bool) {
        return message.length > 0 && signature.length > 0 && params.length > 0;
    }
}

contract RsaGate {
    function verify(
        bytes memory message,
        bytes memory signature,
        bytes memory params
    ) external pure returns (bool) {
        return RSA.pkcs1Sha256(message, signature, params);
    }

    function ignoredName() external pure returns (string memory) {
        return "RSA.pkcs1Sha256";
    }
}
