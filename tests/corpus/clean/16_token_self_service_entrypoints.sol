// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE — standard token entrypoints that need no owner/role modifier.
// Pattern under test: the CALLER is the principal of every operation here — the account
// being debited (`_burn(caller, ..)`, `_transfer(caller, ..)`), the one granting an
// approval over its own balance, or the one whose allowance is spent. The name-based
// access-control rules (`function (transfer|burn|set...)` with no modifier) must
// recognise that, including the `address owner = _msgSender();` alias style, a thin
// overload wrapper, and delegation to a sibling public entrypoint.
// Every finding reported on this file is a suspected false positive.
pragma solidity 0.8.24;

contract SelfServiceToken {
    string public constant name = "Self Service";
    uint8 public constant decimals = 18;

    uint256 public totalSupply;
    mapping(address => uint256) private _balances;
    mapping(address => mapping(address => uint256)) private _allowances;
    mapping(address => mapping(address => bool)) private _operators;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event OperatorSet(address indexed owner, address indexed operator, bool approved);

    error InsufficientBalance(address account, uint256 balance, uint256 needed);
    error InsufficientAllowance(address spender, uint256 allowance, uint256 needed);
    error ZeroAddress();

    constructor(uint256 initialSupply) {
        totalSupply = initialSupply;
        _balances[msg.sender] = initialSupply;
        emit Transfer(address(0), msg.sender, initialSupply);
    }

    function balanceOf(address account) external view returns (uint256) {
        return _balances[account];
    }

    function transfer(address to, uint256 value) public returns (bool) {
        address owner = _msgSender();
        _transfer(owner, to, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) public returns (bool) {
        address spender = _msgSender();
        _spendAllowance(from, spender, value);
        _transfer(from, to, value);
        return true;
    }

    /// Thin overload: forwards to the three-argument form, which is judged on its own.
    function transferAndNotify(address to, uint256 value) external returns (bool) {
        return transferAndNotify(to, value, "");
    }

    /// Delegates to the public `transfer`, whose own checks still run.
    function transferAndNotify(address to, uint256 value, bytes memory) public returns (bool) {
        return transfer(to, value);
    }

    function approve(address spender, uint256 value) external returns (bool) {
        _approve(_msgSender(), spender, value);
        return true;
    }

    function setOperator(address operator, bool approved) external {
        _operators[msg.sender][operator] = approved;
        emit OperatorSet(msg.sender, operator, approved);
    }

    function burn(uint256 value) external {
        _burn(_msgSender(), value);
    }

    function burnFrom(address account, uint256 value) external {
        if (account != msg.sender && !_operators[account][msg.sender]) {
            _spendAllowance(account, msg.sender, value);
        }
        _burn(account, value);
    }

    function _msgSender() internal view returns (address) {
        return msg.sender;
    }

    function _transfer(address from, address to, uint256 value) internal {
        if (to == address(0)) revert ZeroAddress();
        uint256 fromBalance = _balances[from];
        if (fromBalance < value) revert InsufficientBalance(from, fromBalance, value);
        _balances[from] = fromBalance - value;
        _balances[to] += value;
        emit Transfer(from, to, value);
    }

    function _burn(address from, uint256 value) internal {
        uint256 fromBalance = _balances[from];
        if (fromBalance < value) revert InsufficientBalance(from, fromBalance, value);
        _balances[from] = fromBalance - value;
        totalSupply -= value;
        emit Transfer(from, address(0), value);
    }

    function _approve(address owner, address spender, uint256 value) internal {
        if (spender == address(0)) revert ZeroAddress();
        _allowances[owner][spender] = value;
        emit Approval(owner, spender, value);
    }

    function _spendAllowance(address owner, address spender, uint256 value) internal {
        uint256 current = _allowances[owner][spender];
        if (current != type(uint256).max) {
            if (current < value) revert InsufficientAllowance(spender, current, value);
            _allowances[owner][spender] = current - value;
        }
    }
}
