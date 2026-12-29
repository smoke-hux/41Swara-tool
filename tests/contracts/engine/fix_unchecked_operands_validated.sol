pragma solidity ^0.8.20;

// The true-positive suppression that must survive: a guard naming BOTH operands of the
// unchecked subtraction, and a library routine whose operands are its caller's problem.
library SafeSub {
    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        unchecked {
            return a - b;
        }
    }
}

contract Shares {
    mapping(address => uint256) public shares;

    function burn(uint256 amount) external {
        uint256 balance = shares[msg.sender];
        require(balance >= amount, "insufficient shares");
        unchecked {
            shares[msg.sender] = balance - amount;
        }
    }
}
