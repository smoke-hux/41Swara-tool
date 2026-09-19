// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Admin {
    address public owner;
    address public guardian;
    constructor() { owner = msg.sender; }
    function swapOwner(address newOwner) external {
        require(msg.sender == owner, "not owner");
        require(newOwner != address(0));
        owner = newOwner;
    }
    function swapExactForFee(uint256 a) external pure returns (uint256) { return a; }
}
