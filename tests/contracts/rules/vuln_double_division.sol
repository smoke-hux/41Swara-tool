// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 45: TWO divisions in one expression, so the first
// truncation feeds the second and the relative error compounds. The old rule's pattern
// (`a * b / c * d`) contained exactly one division -- in the recommended order.
//
// Pinned pre-0.8 because the false-positive filter drops every ArithmeticIssues finding on
// 0.8+ (issue #10 item 13, owned by the engine track).
pragma solidity 0.7.6;

contract Fees {
    function share(uint256 amount, uint256 users, uint256 rounds)
        external
        pure
        returns (uint256)
    {
        return amount / users / rounds;
    }
}
