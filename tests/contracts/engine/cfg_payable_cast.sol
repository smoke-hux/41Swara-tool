pragma solidity ^0.8.20;

contract C {
    mapping(address => uint256) public balances;

    function f() external {
        (bool ok,) = payable(msg.sender).call{value: 1}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
