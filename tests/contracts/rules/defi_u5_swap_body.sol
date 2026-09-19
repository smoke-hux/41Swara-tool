// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Z {
    event Done(address a, uint b, uint c);
    function swapTokens(uint amountIn, uint amountOutMin, uint deadline) external {
        emit Done(msg.sender, 0, amountIn);
    }
    function reportedBalance(uint x) external {
        emit Done(msg.sender, x, 0);
    }
}
