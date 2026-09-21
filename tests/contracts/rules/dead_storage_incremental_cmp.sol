// SPDX-License-Identifier: MIT
// FALSE-POSITIVE TWIN: `[++i]` used in a COMPARISON, not an assignment. Nothing grows
// here, and the bare `mapping(..)` declaration on its own is not a finding either.
pragma solidity 0.8.24;

contract Checker {
    uint256 public cursor;
    mapping(uint256 => uint256) public expected;
    uint256[4] private slots;

    function verify(uint256 value) external returns (bool) {
        uint256 i = cursor;
        require(slots[++i] == value, "mismatch");
        cursor = i;
        return expected[i] == value;
    }
}
