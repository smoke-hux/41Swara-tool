pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function withdraw() external {
        // the accounting below closes the position }
        _send(msg.sender, balances[msg.sender]);
    }

    function _send(address to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        require(ok);
        balances[to] = 0;
    }
}
