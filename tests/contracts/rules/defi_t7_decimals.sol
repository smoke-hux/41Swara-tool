// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Fees {
    uint256 public constant PRECISION = 1e18;
    uint256 public constant FEE_DENOMINATOR = 1e6;
    uint256 public fee = 3000;
    function apply(uint256 amount) external view returns (uint256) {
        return amount * (FEE_DENOMINATOR - fee) / FEE_DENOMINATOR;
    }
}
