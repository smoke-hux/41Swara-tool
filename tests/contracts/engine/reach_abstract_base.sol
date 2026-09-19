pragma solidity ^0.8.20;

// The public caller lives in a derived contract in another file. An internal function of
// an abstract base is an entry point as far as this file can tell.
abstract contract WithdrawBase {
    mapping(address => uint256) internal _balances;

    function _withdraw(address to) internal {
        uint256 amount = _balances[to];
        (bool ok,) = to.call{value: amount}("");
        require(ok);
        _balances[to] = 0;
    }
}
