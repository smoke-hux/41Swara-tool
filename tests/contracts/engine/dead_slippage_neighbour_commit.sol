// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRouter {
    function swapExactTokensForTokens(uint256 a, uint256 b, address[] calldata p, address t, uint256 d) external;
}

contract Trader {
    IRouter public router;
    mapping(bytes32 => bool) public commitments;

    function commitTrade(bytes32 commitHash) external {
        commitments[commitHash] = true;
    }

    function badSwap(address[] calldata path) external {
        router.swapExactTokensForTokens(1000, 0, path, msg.sender, block.timestamp);
    }
}
