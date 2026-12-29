// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Two back-to-back `unchecked` blocks, each safe on its own terms: the subtraction is
/// guarded and the counter only adds a literal. They must be judged as two blocks, not
/// merged into one whose `-=` disqualifies the literal-add excuse for the second.
contract Adjacent {
    mapping(address => uint256) public bal;
    uint256 public nonce;

    function move(address from, uint256 amt) external {
        if (bal[from] < amt) revert();
        unchecked {
            bal[from] -= amt;
        }
        unchecked {
            nonce += 1;
        }
    }
}
