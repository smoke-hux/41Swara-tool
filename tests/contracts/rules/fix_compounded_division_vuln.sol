// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract CompoundedDivision {
    /// Two truncating divisions feed into each other.
    function shareOf(uint256 total, uint256 users, uint256 rounds) external pure returns (uint256) {
        uint256 perUser = total / users / rounds;
        return perUser;
    }

    function weighted(uint256 total, uint256 users, uint256 weight, uint256 rounds)
        external
        pure
        returns (uint256)
    {
        return total / users * weight / rounds;
    }
}
