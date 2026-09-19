// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IRouter { function swapExactTokensForTokens(uint,uint,address[] calldata,address,uint) external returns (uint[] memory); }
contract A {
    IRouter router;
    function go(address[] calldata path, uint minOut, uint deadline) external {
        router.swapExactTokensForTokens(1000, minOut, path, msg.sender, deadline);
    }
}
