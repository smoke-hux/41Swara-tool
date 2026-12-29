// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Token {
    mapping(address => uint256) private _balances;
    uint256 private _totalSupply;

    /// OpenZeppelin's `_mint`: the checked `_totalSupply += amount` bounds the unchecked
    /// part-add, so no guard exists to find and none is needed.
    function _mint(address account, uint256 amount) internal {
        _totalSupply += amount;
        unchecked {
            _balances[account] += amount;
        }
    }

    /// The same shape with SUBTRACTION. A preceding checked ADD proves nothing about an
    /// unchecked subtraction, so this underflow must still be reported.
    function drain(address user, uint256 amount) external {
        _totalSupply += amount;
        unchecked {
            _balances[user] -= amount;
        }
    }
}
