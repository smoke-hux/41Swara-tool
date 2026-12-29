// SPDX-License-Identifier: MIT
// FALSE-POSITIVE FIXTURE for issue #10 item 44: pinned at or above 0.8.34, the release that
// fixed the transient-storage clearing codegen bug, so 41S-085 must stay silent.
pragma solidity ^0.8.34;

contract FixedCompiler {
    uint256 transient lock;
    uint256 persist;

    function f() external {
        lock = 1;
        persist = 1;
        lock = 0;
        persist = 0;
    }
}
