// SPDX-License-Identifier: MIT
// FALSE-POSITIVE FIXTURE for issue #10 item 39: this vault DOES mitigate the first-depositor
// inflation attack, but spells its offset `virtualShares` instead of one of the seven exact
// constant names the old allow-list accepted.
pragma solidity 0.8.24;

contract OffsetVault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    uint256 private constant virtualShares = 1e3;

    function convertToShares(uint256 assets) public view returns (uint256) {
        return (assets * (totalSupply + virtualShares)) / (totalAssets + 1);
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        shares = convertToShares(assets);
        totalAssets += assets;
        totalSupply += shares;
        receiver;
    }
}
