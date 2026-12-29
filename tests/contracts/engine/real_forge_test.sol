pragma solidity ^0.8.20;
import "forge-std/Test.sol";

// A genuine Foundry harness: its Low/Info noise is dropped, but a Critical is still a
// Critical -- strict mode lowers confidence, it does not zero the report.
contract VaultTest is Test {
    mapping(address => uint256) public balances;
    address public owner;
    function testWithdraw() external {
        uint256 amt = balances[msg.sender];
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] = 0;
    }
    function setOwner(address o) external { owner = o; }
}
