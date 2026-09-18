// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IFlashBorrower {
    function onFlash(uint256 amount) external;
}

contract TransientPoolVuln {
    bool transient locked;
    address transient currentBorrower;
    mapping(address => uint256) public balances;

    // VULNERABLE: the lock is taken and never released, so the pool can be entered
    // only once per transaction (breaks multicall / 4337 bundles / 7702 batches).
    modifier nonReentrantOnce() {
        require(!locked, "locked");
        locked = true;
        _;
    }

    // VULNERABLE: callback context survives into later calls of the same tx.
    function flash(uint256 amount) external nonReentrantOnce {
        currentBorrower = msg.sender;
        IFlashBorrower(msg.sender).onFlash(amount);
    }

    function repay() external payable {
        balances[currentBorrower] += msg.value;
    }
}
