// SPDX-License-Identifier: MIT
// FALSE-POSITIVE FIXTURE for issue #10 item 47: `require(msg.sender == address(this))` is the
// ordinary "only this contract may call me" guard used by governors and timelocks. On its own
// it is not an EIP-7702 delegate, which is what 41S-086 claims.
pragma solidity 0.8.24;

contract Timelock {
    uint256 public delay;
    mapping(bytes32 => bool) public queued;

    function updateDelay(uint256 newDelay) external {
        require(msg.sender == address(this), "only self");
        delay = newDelay;
    }

    function queue(bytes32 id) external {
        queued[id] = true;
    }
}
