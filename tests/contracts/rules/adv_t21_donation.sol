// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transfer(address,uint256) external returns (bool); }
contract Sweeper2 {
    address public operator;
    constructor() { operator = msg.sender; }
    function sweep(IERC20 token) external {
        require(msg.sender == operator, "not operator");
        uint256 bal = token.balanceOf(address(this));
        require(token.transfer(operator, bal));
    }
}
