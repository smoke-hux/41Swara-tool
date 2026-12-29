// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract L {
    uint public collateralFactor;
    function borrowRatePerBlock() external view returns (uint) { return collateralFactor + 1; }
    function liquidateCalculateSeizeTokens(uint a) external pure returns (uint) { return a; }
}
