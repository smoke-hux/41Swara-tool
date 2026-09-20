// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    function swapExactTokensForTokens(uint256 a, uint256 b, address[] calldata p, address t, uint256 d) external;
}

contract Trader {
    IRouter public router;

    function badSwap(address[] calldata path) internal {
        router.swapExactTokensForTokens(1000, 0, path, msg.sender, block.timestamp);
    }
}
