// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Hyphenated path segments: the guard class used to include `-`, so each of these
// matched "Compounded Division Truncation" at the hyphen.
import "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import "forge-std/interfaces/IERC20.sol";
import "@redstone-oracles-monorepo/packages/evm-connector/contracts/data-services/MainDemo.sol";

contract PathsOnly {
    uint256 public total;

    /// A real compounded division must still be reported: two truncations feed each other.
    function shareOf(uint256 amount, uint256 users, uint256 rounds) external pure returns (uint256) {
        return amount / users / rounds;
    }
}
