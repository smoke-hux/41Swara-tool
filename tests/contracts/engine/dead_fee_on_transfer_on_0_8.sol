// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// Neither the 0.8 compiler nor SafeMath has anything to say about assuming the
/// transferred amount arrived in full, so neither may suppress this finding.
contract FeeOnTransferAccounting {
    IERC20 public token;
    mapping(address => uint256) public credited;

    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        credited[msg.sender] = token.balanceOf(address(this)) + amount;
    }
}
