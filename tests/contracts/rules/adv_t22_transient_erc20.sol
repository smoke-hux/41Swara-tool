// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
interface IERC20 { function transfer(address,uint256) external returns (bool); }
contract T {
    bool transient locked;
    IERC20 public immutable token;
    constructor(IERC20 t) { token = t; }
    function pay(address to, uint256 amount) external {
        require(!locked); locked = true;
        require(token.transfer(to, amount));
        locked = false;
    }
}
