// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a, "overflow");
        return c;
    }
}

/// The twin: SafeMath is genuinely in use, so the suppression must still apply.
contract Ledger {
    using SafeMath for uint256;

    uint256 public total;

    function credit(uint256 a, uint256 b) external {
        uint256 c = a + b;
        total = c;
    }
}
