// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Keeper batcher sized against the old 30M block gas limit.
contract BatchSettlerVuln {
    uint256 internal constant MIN_BATCH_GAS = 20_000_000;
    address public immutable target;

    constructor(address t) {
        target = t;
    }

    // VULNERABLE: post-Fusaka a transaction holds at most 16,777,216 gas, so this
    // require can never pass.
    function settleAll(bytes[] calldata calls) external {
        require(gasleft() >= MIN_BATCH_GAS, "need full-block gas");
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = target.call(calls[i]);
            require(ok, "call failed");
        }
    }

    // Low: promises the callee 25M gas it can never get.
    function settleOne(bytes calldata data) external {
        (bool ok, ) = target.call{gas: 25e6}(data);
        require(ok, "call failed");
    }
}
