// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 30: an 18-decimal and an 8-decimal quantity ADDED
// together, so one side is off by 10^10 (the Aevo pattern).
pragma solidity 0.8.24;

contract Collateral {
    function totalValue(uint256 tokenAmount, uint256 feedPrice)
        external
        pure
        returns (uint256)
    {
        return tokenAmount * 1e18 + feedPrice * 1e8;
    }
}
