// SPDX-License-Identifier: MIT
// SAFE TWIN of pre08_arith_v07_vuln.sol: the same six operations on the same
// pragma, routed through a checked-math library. The pre-0.8 arithmetic rules
// must stay silent.
pragma solidity 0.7.6;

library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a, "add overflow");
        return c;
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b <= a, "sub underflow");
        return a - b;
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        if (a == 0) {
            return 0;
        }
        uint256 c = a * b;
        require(c / a == b, "mul overflow");
        return c;
    }
}

contract CheckedLegacyMath {
    using SafeMath for uint256;

    uint256 public epoch;
    uint256 public activeStakers;
    uint256 public poolCap;

    mapping(address => uint256) public ledger;

    function total(uint256 principal, uint256 bonus) public pure returns (uint256) {
        return principal.add(bonus);
    }

    function remaining(uint256 deposited, uint256 amount) public pure returns (uint256) {
        return deposited.sub(amount);
    }

    function cost(uint256 count, uint256 unitPrice) public pure returns (uint256) {
        return count.mul(unitPrice);
    }

    function advanceEpoch() public {
        epoch = epoch.add(1);
    }

    function retireStaker() public {
        activeStakers = activeStakers.sub(1);
    }

    function withinCap(address who, uint256 amount) public view returns (bool) {
        return balanceOf(who).add(amount) <= poolCap;
    }

    function balanceOf(address who) public view returns (uint256) {
        return ledger[who];
    }
}
