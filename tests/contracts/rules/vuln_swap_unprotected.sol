// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 31: a real trade with neither a minimum output nor a
// deadline is unambiguously sandwichable (unlike `swapOwner(address)`).
pragma solidity 0.8.24;

contract NaiveAmm {
    mapping(address => uint256) public reserveIn;
    mapping(address => uint256) public reserveOut;

    function swapExactIn(address tokenIn, address tokenOut, uint256 amountIn)
        external
        returns (uint256 amountOut)
    {
        uint256 rIn = reserveIn[tokenIn];
        uint256 rOut = reserveOut[tokenOut];
        amountOut = (amountIn * rOut) / (rIn + amountIn);
        reserveIn[tokenIn] = rIn + amountIn;
        reserveOut[tokenOut] = rOut - amountOut;
    }
}
