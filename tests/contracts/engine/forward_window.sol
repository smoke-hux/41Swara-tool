pragma solidity ^0.8.20;

// `withdrawFees` has no caller check. The function DECLARED AFTER IT writes
// `balances[msg.sender]`, which a flat forward window took for this function's evidence.
contract Bank {
    uint256 public fees;
    mapping(address => uint256) public balances;

    function withdrawFees(address to) external { fees = 0; payable(to).transfer(1); }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
