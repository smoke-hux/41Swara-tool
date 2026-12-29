// SPDX-License-Identifier: MIT
// COVERAGE FIXTURE — the pre-0.8 arithmetic rules. They are registered only for
// CompilerVersion V04..V07, and before this fixture the corpus held no file that
// reached them. Each rule gets its own function: ArithmeticIssues findings inside
// one function are merged by the dedup pass, so co-locating them would hide all
// but the loudest.
pragma solidity 0.7.6;

contract LegacyMath {
    uint256 public epoch;
    uint256 public activeStakers;
    uint256 public poolCap;

    mapping(address => uint256) public ledger;

    // Integer Overflow Risk (Pre-0.8.0)
    function total(uint256 principal, uint256 bonus) public pure returns (uint256) {
        uint256 sum = principal + bonus;
        return sum;
    }

    // Integer Underflow Risk (Pre-0.8.0)
    function remaining(uint256 deposited, uint256 amount) public pure returns (uint256) {
        uint256 left = deposited - amount;
        return left;
    }

    // Integer Multiplication Overflow Risk
    function cost(uint256 count, uint256 unitPrice) public pure returns (uint256) {
        uint256 amount = count * unitPrice;
        return amount;
    }

    // Unchecked Increment (Pre-0.8.0)
    function advanceEpoch() public {
        epoch++;
    }

    // Unchecked Decrement (Pre-0.8.0)
    function retireStaker() public {
        activeStakers--;
    }

    // Token Balance Manipulation
    function withinCap(address who, uint256 amount) public view returns (bool) {
        return balanceOf(who) + amount <= poolCap;
    }

    function balanceOf(address who) public view returns (uint256) {
        return ledger[who];
    }
}
