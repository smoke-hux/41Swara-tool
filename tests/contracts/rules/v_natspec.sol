// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract N {
    uint256 public x;
    /// @notice Sets x
    /// @param v the new value
    function setX(uint256 v) external {
        x = v;
    }
    /// @notice Reads x
    function getX() external view returns (uint256) {
        return x;
    }
}
