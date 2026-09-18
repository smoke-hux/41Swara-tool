// SPDX-License-Identifier: MIT
// EXPECT: ERC7540UnauthorizedRequest
// VULN CORPUS CASE - ERC-7540 async vault: requestDeposit/requestRedeem spend `owner` funds for anyone.
pragma solidity 0.8.30;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// ERC-7540 async vault without the owner/operator rule.
contract AsyncVaultVuln {
    IERC20 public immutable asset;
    mapping(address => uint256) public pendingDeposit;
    mapping(address => uint256) public pendingRedeem;
    mapping(address => uint256) public balanceOf;

    constructor(IERC20 a) {
        asset = a;
    }

    // VULNERABLE: requestDeposit(x, attacker, victim) spends the victim's approval.
    function requestDeposit(uint256 assets, address controller, address owner) external returns (uint256) {
        require(asset.transferFrom(owner, address(this), assets), "pull failed");
        pendingDeposit[controller] += assets;
        return 0;
    }

    // VULNERABLE: locks the victim's shares into a request the attacker controls.
    function requestRedeem(uint256 shares, address controller, address owner) external returns (uint256) {
        balanceOf[owner] -= shares;
        pendingRedeem[controller] += shares;
        return 0;
    }
}
