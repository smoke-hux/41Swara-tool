// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for "Storage Operations in Loops". The old pattern required the literal
// keyword `mapping` INSIDE the loop body -- a keyword that only ever appears in a
// declaration -- so the canonical unbounded airdrop produced nothing.
pragma solidity 0.8.24;

contract Airdrop {
    mapping(address => uint256) public balances;

    function airdrop(address[] calldata users, uint256 amount) external {
        for (uint256 i = 0; i < users.length; i++) {
            balances[users[i]] = amount;
        }
    }

    function topUp(address[] calldata users, uint256[] calldata amounts) external {
        for (uint256 i = 0; i < users.length; i++) {
            balances[users[i]] += amounts[i];
        }
    }
}
