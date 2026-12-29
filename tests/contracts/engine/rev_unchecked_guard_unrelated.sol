// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A REAL underflow: the guard names both `user` and `amount`, but its two comparisons
/// are unrelated non-zero checks. Nothing relates `amount` to `balances[user]`.
contract Vault {
    mapping(address => uint256) public balances;

    function debit(address user, uint256 amount) external {
        require(user != address(0) && amount > 0, "zero");
        unchecked {
            balances[user] -= amount;
        }
    }
}
