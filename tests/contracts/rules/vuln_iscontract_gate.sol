// SPDX-License-Identifier: MIT
// FIXTURE for issue #10 item 28: the finding stays, but its recommendation must not
// suggest `msg.sender == tx.origin` (41S-062 forbids that idiom post-EIP-7702).
pragma solidity 0.8.24;

contract HumansOnly {
    mapping(address => uint256) public entries;

    function enter() external {
        require(msg.sender.code.length == 0, "EOAs only");
        entries[msg.sender] += 1;
    }
}
