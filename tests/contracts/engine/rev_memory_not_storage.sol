// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Neither function can grow storage: both are `pure` and both write a local `memory`
/// array. An indexed write alone is not evidence of a storage DoS.
contract MemoryOnly {
    function dedupe(uint256[] calldata indexes) external pure returns (uint256) {
        bool[] memory seen = new bool[](256);
        for (uint256 i = 0; i < indexes.length; i++) {
            seen[indexes[i]] = true;
        }
        return indexes.length;
    }

    function pack(uint256 v) external pure returns (uint256) {
        uint256[8] memory slots;
        uint256 counter = 0;
        slots[++counter] = v;
        return slots[1];
    }
}
