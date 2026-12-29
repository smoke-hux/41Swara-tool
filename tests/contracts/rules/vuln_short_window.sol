// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 25: a settlement window measured in BARE SECONDS is
// narrow enough for the block proposer to step over it or land inside it.
pragma solidity 0.8.24;

contract Jackpot {
    uint256 public settlementTime;
    uint256 public jackpot;

    function settle() external {
        require(block.timestamp <= settlementTime + 2, "window closed");
        payable(msg.sender).transfer(jackpot);
        jackpot = 0;
    }
}
