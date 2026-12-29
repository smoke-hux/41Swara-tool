// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// None of these can grow storage: every indexed write targets a local `memory` array or a
/// `memory` parameter. An indexed write alone is not evidence of a storage DoS.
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

    /// NOT `pure`, so the visibility check cannot carry this one: the exclusion has to read
    /// the write target out of the multiline rule's span, which starts at the `for (` header.
    uint256 public calls;

    function tally(uint256[] calldata indexes) external returns (uint256) {
        bool[] memory seen = new bool[](256);
        for (uint256 i = 0; i < indexes.length; i++) {
            seen[indexes[i]] = true;
        }
        calls += 1;
        return indexes.length;
    }
}
