// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Staking pool crediting deposits from the ERC-1363 callback.
contract StakingReceiverVuln {
    address public immutable acceptedToken;
    mapping(address => uint256) public staked;

    constructor(address t) {
        acceptedToken = t;
    }

    // VULNERABLE: callable directly; `amount` is whatever the caller says.
    function onTransferReceived(address, address from, uint256 amount, bytes calldata)
        external
        returns (bytes4)
    {
        staked[from] += amount;
        return this.onTransferReceived.selector;
    }
}
