// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Two unrelated functions. The one with dynamic parameters never hashes; the one that
/// hashes packs a single fixed-size value, which cannot collide.
contract SeparateFunctions {
    mapping(string => string) private names;

    function setInfo(string memory a, string calldata b) external {
        names[a] = b;
    }

    function id(bytes32 x) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(x));
    }
}
