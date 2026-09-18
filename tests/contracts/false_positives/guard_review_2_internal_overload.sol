// SPDX-License-Identifier: MIT
// REVIEW GUARD 2: a thin wrapper that forwards to an INTERNAL overload is not excused.
// The overload doing the damage is never judged by the access-control rules (it is not
// public), so the public wrapper must be reported.
pragma solidity 0.8.24;

contract Drain {
    receive() external payable {}

    // VULNERABLE: forwards the whole balance to the caller through an internal overload.
    function withdraw() public {
        withdraw(address(this).balance);
    }

    function withdraw(uint256 amount) internal {
        payable(msg.sender).transfer(amount);
    }
}
