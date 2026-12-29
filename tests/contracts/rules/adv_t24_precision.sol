// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract R {
    function rate(uint256 amount, uint256 b, uint256 c) external pure returns (uint256 r) {
        uint256 rateX = amount / (b * c);
        r = rateX;
    }
}
