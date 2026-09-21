// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract T {
    uint256 transient lock;
    uint256 persist;
    function f() external {
        lock = 1;
        persist = 1;
        lock = 0;
        persist = 0;
    }
}
