// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Production code that still carries a debugging import: must NOT be treated as a
// test harness (that would skip every analyzer layer for this file).
import "hardhat/console.sol";

contract PaymentRegistry {
    address public admin;
    mapping(address => bool) public isTokenSupported;

    constructor() {
        admin = msg.sender;
    }

    function addToken(address token) external {
        require(msg.sender == admin, "not admin");
        require(!isTokenSupported[token], "already supported");
        isTokenSupported[token] = true; // 41S-105: never removable
    }

    function pay(address token, uint256 amount) external {
        require(isTokenSupported[token], "unsupported");
        amount;
    }
}
