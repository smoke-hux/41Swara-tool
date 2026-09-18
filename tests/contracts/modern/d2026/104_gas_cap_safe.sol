// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract BatchSettlerSafe {
    uint256 internal constant MIN_BATCH_GAS = 2_000_000;
    uint256 internal constant BIG_NUMBER = 50_000_000; // not a gas amount
    address public immutable target;
    uint256 public cap = BIG_NUMBER;

    constructor(address t) {
        target = t;
    }

    function settle(bytes[] calldata calls, uint256 from, uint256 to) external {
        require(gasleft() >= MIN_BATCH_GAS, "need gas");
        require(to <= calls.length && from <= to, "range");
        for (uint256 i = from; i < to; i++) {
            (bool ok, ) = target.call{gas: 500_000}(calls[i]);
            require(ok, "call failed");
        }
    }
}
