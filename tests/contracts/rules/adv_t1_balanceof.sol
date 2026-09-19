// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transfer(address,uint256) external returns (bool); }
contract Sweeper {
    address public owner;
    constructor() { owner = msg.sender; }
    function sweep(IERC20 token) external {
        require(msg.sender == owner, "not owner");
        uint256 bal = token.balanceOf(address(this));
        token.transfer(owner, bal);
    }
}
