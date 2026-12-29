// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The true-positive twin: an unbounded loop writing a storage mapping.
contract Airdrop {
    mapping(address => uint256) public balances;

    function airdrop(address[] calldata users, uint256[] calldata amounts) external {
        for (uint256 i = 0; i < users.length; i++) {
            balances[users[i]] = amounts[i];
        }
    }
}
