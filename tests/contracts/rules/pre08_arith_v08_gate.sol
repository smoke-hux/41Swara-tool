// SPDX-License-Identifier: MIT
// VERSION-GATE TWIN of pre08_arith_v07_vuln.sol: byte-for-byte the same shapes on
// Solidity 0.8, where the compiler reverts on overflow. None of the pre-0.8
// arithmetic rules may be registered, let alone fire.
pragma solidity 0.8.24;

contract CheckedMath {
    uint256 public epoch;
    uint256 public activeStakers;
    uint256 public poolCap;

    mapping(address => uint256) public ledger;

    function total(uint256 principal, uint256 bonus) public pure returns (uint256) {
        uint256 sum = principal + bonus;
        return sum;
    }

    function remaining(uint256 deposited, uint256 amount) public pure returns (uint256) {
        uint256 left = deposited - amount;
        return left;
    }

    function cost(uint256 count, uint256 unitPrice) public pure returns (uint256) {
        uint256 amount = count * unitPrice;
        return amount;
    }

    function advanceEpoch() public {
        epoch++;
    }

    function retireStaker() public {
        activeStakers--;
    }

    function withinCap(address who, uint256 amount) public view returns (bool) {
        return balanceOf(who) + amount <= poolCap;
    }

    function balanceOf(address who) public view returns (uint256) {
        return ledger[who];
    }
}
