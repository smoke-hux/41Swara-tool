// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library FixedPointMathLib { function mulDivDown(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) { return a * b / d; } function mulDivUp(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) { return (a * b + d - 1) / d; } }
contract Vault {
    using FixedPointMathLib for uint256;
    uint256 public totalAssets; uint256 public totalSupply; uint256 public constant FEE_BPS = 10;
    function previewRedeem(uint256 shares) external view returns (uint256 assetsOut, uint256 fee) {
        uint256 gross = shares.mulDivDown(totalAssets, totalSupply);
        fee = gross.mulDivUp(FEE_BPS, 10000);
        assetsOut = gross - fee;
    }
}
