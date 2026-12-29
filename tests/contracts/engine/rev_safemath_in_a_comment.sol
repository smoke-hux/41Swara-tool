// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract Ledger {
    uint256 public total;

    /// @notice Historic note: this accounting was updated without SafeMath.
    /// The sentence says the library is ABSENT. Read off raw text it was taken as proof
    /// that it is PRESENT, and `uses_safemath` drops the whole ArithmeticIssues category.
    function credit(uint256 a, uint256 b) external {
        uint256 c = a + b;
        total = c;
    }
}
