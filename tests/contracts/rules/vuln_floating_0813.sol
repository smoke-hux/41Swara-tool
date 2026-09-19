// SPDX-License-Identifier: MIT
// FIXTURE for issue #10 item 42: the early-0.8.x advisories required an EXACT pin, so the
// far more common floating form never reached them.
pragma solidity ^0.8.13;

contract Optimized {
    uint256 public value;

    function set(uint256 v) external {
        value = v;
    }
}
