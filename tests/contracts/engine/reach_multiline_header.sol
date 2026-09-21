pragma solidity ^0.8.20;

contract Bank {
    mapping(address => uint256) public balances;

    function withdraw(
        address to,
        uint256 amount
    )
        external
    {
        _send(to, amount);
    }

    function _send(address to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        require(ok);
        balances[to] = 0;
    }
}
