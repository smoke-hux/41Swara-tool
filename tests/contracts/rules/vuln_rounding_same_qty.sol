// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 35: the SAME quantity (`assets`) is computed with a
// down-rounding helper on one path and an up-rounding helper on the other, so the two
// results disagree by one wei and the discrepancy can be harvested in a loop.
pragma solidity 0.8.24;

library FixedPointMathLib {
    function mulDivDown(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        return (a * b) / d;
    }

    function mulDivUp(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        return (a * b + d - 1) / d;
    }
}

contract DriftingVault {
    using FixedPointMathLib for uint256;

    uint256 public totalAssets;
    uint256 public totalSupply;

    function quote(uint256 shares, bool up) external view returns (uint256 assets) {
        assets = shares.mulDivDown(totalAssets, totalSupply);
        if (up) {
            assets = shares.mulDivUp(totalAssets, totalSupply);
        }
    }
}
