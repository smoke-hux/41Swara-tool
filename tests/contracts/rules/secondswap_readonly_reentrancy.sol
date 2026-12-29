// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IToken {
    function safeTransfer(address to, uint256 amount) external;
}

// SecondSwap StepVesting: every write happens before the transfer (CEI), so no view can
// observe a half-updated state during a callback.
contract StepVesting {
    IToken public token;
    mapping(address => uint256) public totalAmount;
    mapping(address => uint256) public amountClaimed;

    function total(address who) external view returns (uint256) {
        return totalAmount[who];
    }

    function claim(uint256 amount) external {
        require(totalAmount[msg.sender] - amountClaimed[msg.sender] >= amount, "nothing");
        amountClaimed[msg.sender] += amount;
        token.safeTransfer(msg.sender, amount);
    }
}

// Writes after the call: `totalShares()` reads a stale value while the recipient runs.
contract Pool {
    uint256 public shares;
    mapping(address => uint256) public sharesOf;

    function totalShares() external view returns (uint256) {
        return shares;
    }

    function exit() external {
        uint256 s = sharesOf[msg.sender];
        (bool ok, ) = msg.sender.call{value: s}("");
        require(ok, "send");
        shares -= s;
        sharesOf[msg.sender] = 0;
    }
}
