// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The guard computes `total + amount` CHECKED, so the unchecked add below cannot wrap.
/// The balance subtraction is related to its bound by one comparison.
contract Capped {
    uint256 public constant CAP = 1e30;
    uint256 public total;
    mapping(address => uint256) public balances;

    function add(uint256 amount) external {
        require(total + amount <= CAP, "cap");
        unchecked {
            total += amount;
        }
    }

    function take(uint256 amount) external {
        uint256 balance = balances[msg.sender];
        if (balance < amount) revert();
        unchecked {
            balances[msg.sender] = balance - amount;
        }
    }
}
