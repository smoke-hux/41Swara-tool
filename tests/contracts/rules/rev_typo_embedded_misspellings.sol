// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A misspelling is a misspelling wherever it sits in an identifier. The fix for the
/// `Deposited` false positive put a word boundary on BOTH ends of the whole alternation,
/// which silently stopped the rule reporting any of the names below.
contract Ledger {
    uint256 public recievedTotal;
    uint256 private _transferedAmount;

    event Withdrawl(address indexed who, uint256 amount);

    function recieveEther() external payable {
        recievedTotal += msg.value;
    }

    function settle(uint256 amount) external {
        _transferedAmount = amount;
        emit Withdrawl(msg.sender, amount);
    }

    /// Spelled right, and must stay quiet: this is the one the boundary exists for.
    event Deposited(address indexed who, uint256 amount);

    function deposit() external payable {
        emit Deposited(msg.sender, msg.value);
    }
}
