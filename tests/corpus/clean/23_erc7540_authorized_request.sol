// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE
// Pattern under test: ERC-7540 requests gated on owner == msg.sender or operator approval.
// Every finding reported on this file is a suspected FALSE POSITIVE.
pragma solidity 0.8.30;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract AsyncVaultSafe {
    IERC20 public immutable asset;
    mapping(address => uint256) public pendingDeposit;
    mapping(address => uint256) public pendingRedeem;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => bool)) public isOperator;

    constructor(IERC20 a) {
        asset = a;
    }

    function setOperator(address operator, bool approved) external returns (bool) {
        isOperator[msg.sender][operator] = approved;
        return true;
    }

    function requestDeposit(uint256 assets, address controller, address owner) external returns (uint256) {
        require(owner == msg.sender || isOperator[owner][msg.sender], "unauthorized");
        require(asset.transferFrom(owner, address(this), assets), "pull failed");
        pendingDeposit[controller] += assets;
        return 0;
    }

    // Authorization factored into a helper; no operator mapping mentioned inline.
    function requestRedeem(uint256 shares, address controller, address owner) external returns (uint256) {
        _authorize(owner);
        balanceOf[owner] -= shares;
        pendingRedeem[controller] += shares;
        return 0;
    }

    function _authorize(address account) internal view {
        require(account == msg.sender, "unauthorized");
    }
}
