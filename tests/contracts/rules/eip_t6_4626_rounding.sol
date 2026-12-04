// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ERC4626} from "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    uint256 internal constant VIRTUAL_SHARES = 1e6;
    uint256 internal constant VIRTUAL_ASSETS = 1;
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * (totalSupply + VIRTUAL_SHARES) / (totalAssets + VIRTUAL_ASSETS);
    }
    function convertToAssets(uint256 shares) public view returns (uint256) {
        return shares * (totalAssets + VIRTUAL_ASSETS) / (totalSupply + VIRTUAL_SHARES);
    }
    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        shares = convertToShares(assets);
        totalAssets += assets;
        totalSupply += shares;
    }
}
