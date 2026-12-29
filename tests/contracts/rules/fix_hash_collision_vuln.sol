// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract PackedCollision {
    mapping(bytes32 => bool) public used;

    /// Two adjacent dynamic arguments packed into one digest.
    function commit(string memory user, string memory role) external {
        bytes32 digest = keccak256(abi.encodePacked(user, role));
        used[digest] = true;
    }

    /// EIP-712 digest: every operand is fixed width, so there is no ambiguity.
    function digest712(bytes32 domainSeparator, bytes32 structHash) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator, structHash));
    }
}
