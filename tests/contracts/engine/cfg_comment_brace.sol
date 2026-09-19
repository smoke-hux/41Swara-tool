pragma solidity ^0.8.20;

contract C {
    address public target;
    mapping(address => uint256) public balances;

    function f() external {
        // this comment closes nothing }
        (bool ok,) = target.call("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
