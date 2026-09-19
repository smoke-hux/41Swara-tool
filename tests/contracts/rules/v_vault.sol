// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract V {
    uint256 public totalSupply;
    uint256 public totalAssets;
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 assets) external returns (uint256 shares) {
        require(totalSupply > 0, "seed");
        shares = assets * totalSupply / totalAssets;
        totalSupply += shares;
        totalAssets += assets;
        balanceOf[msg.sender] += shares;
    }
}
