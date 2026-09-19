// SPDX-License-Identifier: MIT
// FIXTURE for issue #10 item 42: the early-0.8.x advisory required an EXACT pin, so the far
// more common floating form never reached it. `^0.8.4` may resolve to 0.8.4 itself.
pragma solidity ^0.8.4;

contract EarlyEight {
    uint256 public value;

    function bump() external {
        value += 1;
    }
}
