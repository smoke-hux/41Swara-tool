// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public liquidity;
    function half(uint256 amountIn) external pure returns (uint256 amountOut) {
        amountOut = amountIn >> 1;
    }
    function transientLockDemo() external view returns (uint256) { return liquidity; }
}
