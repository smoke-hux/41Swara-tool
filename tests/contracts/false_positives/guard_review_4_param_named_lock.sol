// SPDX-License-Identifier: MIT
// REVIEW GUARD 4: a PARAMETER named `lock` is not a reentrancy guard. Only the modifier
// position of the header (after the parameter list, minus `returns (...)`) names guards.
pragma solidity 0.8.24;

contract Escrow {
    struct Lock {
        uint64 until;
    }

    mapping(address => uint256) public credit;
    mapping(address => Lock) public locks;

    function deposit(bool lock) external payable {
        credit[msg.sender] += msg.value;
        if (lock) {
            locks[msg.sender] = Lock(uint64(block.timestamp + 1 days));
        }
    }

    // VULNERABLE: interaction before effect, and `lock`/`mutex` are only parameters and
    // return values here.
    function release(bool lock, Lock memory mutex) external returns (bool locked) {
        require(!lock && mutex.until == 0, "unused");
        uint256 amount = credit[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        credit[msg.sender] = 0;
        locked = false;
    }
}
