// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE
// Pattern under test: a correct contract of the pre-0.8 era. Every arithmetic
// operation goes through a SafeMath library that checks its own result, the
// constructor uses the `constructor` keyword rather than the contract name,
// there is no `suicide()`, no assembly, no ether handling and no downcast.
// This is the precision half of the pre-0.8 rule set: the overflow, underflow,
// multiplication, increment, decrement, division-by-zero and token-balance
// rules that Solidity 0.5.x switches on must all stay silent here.
// Every finding reported on this file is a suspected FALSE POSITIVE.
pragma solidity 0.5.17;

library SafeMath {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a, "SafeMath: addition overflow");
        return c;
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b <= a, "SafeMath: subtraction overflow");
        uint256 c = a - b;
        return c;
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        if (a == 0) {
            return 0;
        }
        uint256 c = a * b;
        require(c / a == b, "SafeMath: multiplication overflow");
        return c;
    }

    function div(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b > 0, "SafeMath: division by zero");
        uint256 c = a / b;
        return c;
    }
}

contract LegacyLedger {
    using SafeMath for uint256;

    string public name = "Legacy Ledger";
    uint8 public decimals = 18;

    address public owner;
    uint256 public cap;
    uint256 public totalSupply;
    uint256 public holderCount;

    mapping(address => uint256) public balances;
    mapping(address => bool) public isHolder;

    event Transfer(address indexed from, address indexed to, uint256 value);

    /// @dev 0.4.22 introduced the `constructor` keyword; using it means renaming
    /// the contract can never turn the initialiser into a callable function.
    constructor(uint256 _cap) public {
        require(_cap > 0, "cap must be positive");
        owner = msg.sender;
        cap = _cap;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function balanceOf(address who) public view returns (uint256) {
        return balances[who];
    }

    /// @dev `add` reverts on overflow, so the cap comparison is exact: there is
    /// no input for which the sum wraps below `cap`.
    function mint(address to, uint256 amount) public onlyOwner {
        require(to != address(0), "zero address");
        uint256 newSupply = totalSupply.add(amount);
        require(newSupply <= cap, "cap exceeded");
        balances[to] = balances[to].add(amount);
        totalSupply = newSupply;
        _countHolder(to);
        emit Transfer(address(0), to, amount);
    }

    /// @dev The `sub` call reverts when `value` exceeds the balance, so the
    /// balance can never wrap to a huge number.
    function transfer(address to, uint256 value) public returns (bool) {
        require(to != address(0), "zero address");
        balances[msg.sender] = balances[msg.sender].sub(value);
        balances[to] = balances[to].add(value);
        _countHolder(to);
        emit Transfer(msg.sender, to, value);
        return true;
    }

    /// @dev Counter maintenance goes through the same checked helpers, so
    /// neither direction can wrap past its bound.
    function _countHolder(address who) internal {
        if (!isHolder[who]) {
            isHolder[who] = true;
            holderCount = holderCount.add(1);
        }
    }

    function forgetHolder(address who) public onlyOwner {
        require(isHolder[who], "not counted");
        require(balances[who] == 0, "balance not empty");
        isHolder[who] = false;
        holderCount = holderCount.sub(1);
    }

    /// @dev Multiply before divide, and the divisor is a checked constant, so
    /// `div` can never be handed a zero denominator.
    function feeOn(uint256 amount, uint256 feeBps) public pure returns (uint256) {
        require(feeBps <= 10000, "fee out of range");
        return amount.mul(feeBps).div(10000);
    }
}
