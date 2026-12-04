// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract D {
    function f(uint256 a, uint256 b) external pure returns (uint256) {
        uint256 x = a * 1e18 + b * 1e18;
        return x;
    }
    function g(uint256 a, uint256 n) external pure returns (uint256) {
        return a >> n;
    }
    function lp(uint256 a, uint256 b) external pure returns (uint256 amountOut) {
        amountOut = a * 5 / 100;
    }
}
