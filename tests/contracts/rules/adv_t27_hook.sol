// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPoolManager {}
contract Hook {
    IPoolManager public immutable poolManager;
    uint256 public lastBlock;
    constructor(IPoolManager pm) { poolManager = pm; }
    function beforeSwap(address sender, bytes calldata key, bytes calldata params, bytes calldata hookData) external returns (bytes4) {
        require(msg.sender == address(poolManager), "not pm");
        lastBlock = block.number;
        (sender, key, params, hookData);
        return this.beforeSwap.selector;
    }
}
