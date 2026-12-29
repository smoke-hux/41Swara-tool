pragma solidity ^0.8.20;
// This contract is Tested by the CI pipeline, and was once
// import "hardhat/console.sol";
// A helper named Testable lives elsewhere: contract Vault is Testable would not count.
contract Vault {
    mapping(address => uint256) public balances;
    address public owner;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 amt = balances[msg.sender];
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
    function setOwner(address o) external { owner = o; }
}
