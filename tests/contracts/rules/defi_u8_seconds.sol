// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract T {
    uint256 public constant COOLDOWN = 10 minutes;
    mapping(address => uint256) public last;
    function ping() external {
        require(block.timestamp >= last[msg.sender] + COOLDOWN, "cooldown");
        last[msg.sender] = block.timestamp;
    }
    function pong() external view returns (bool) {
        return block.timestamp > last[msg.sender];
    }
}
