// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    function swapExactTokensForTokens(uint256 a, uint256 b, address[] calldata p, address t, uint256 d) external;
}

contract Trader {
    IRouter public router;
    uint256 private lastTrade;

    function badSwap(address[] calldata path) external {
        router.swapExactTokensForTokens(1000, 0, path, msg.sender, block.timestamp);
    }
}
