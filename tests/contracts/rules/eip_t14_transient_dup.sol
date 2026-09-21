// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
contract Guard {
    bool transient locked;
    modifier nonReentrant() {
        require(!locked, "reent");
        locked = true;
        _;
    }
    function f() external nonReentrant {}
}
