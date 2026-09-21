// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The real bug: one quantity assigned a down-rounded and an up-rounded value.
contract Vault {
    function preview(uint256 assets, uint256 s, uint256 a, bool up) internal pure returns (uint256) {
        uint256 shares = mulDivDown(assets, s, a);
        if (up) {
            shares = mulDivUp(assets, s, a);
        }
        return shares;
    }

    function mulDivUp(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        return (x * y + d - 1) / d;
    }

    function mulDivDown(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        return (x * y) / d;
    }
}
