// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC721/utils/ERC721Holder.sol";

/// Nothing here divides twice. The only `a/b/c` text in the file is an import path.
contract PathsOnly {
    IERC20 public immutable asset;

    constructor(IERC20 asset_) {
        asset = asset_;
    }

    /// See https://docs.example.com/a/b/c for the derivation.
    function half(uint256 amount) external pure returns (uint256) {
        return amount / 2;
    }

    function scaled(uint256 amount, uint256 price) external pure returns (uint256) {
        return (amount * price) / 1e18;
    }
}
