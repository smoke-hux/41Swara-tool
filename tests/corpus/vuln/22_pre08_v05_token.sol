// SPDX-License-Identifier: MIT
// EXPECT: PragmaIssues, ArithmeticIssues, AccessControl, GasOptimization
// VULN CORPUS CASE — a capped ERC-20 pinned to Solidity 0.5.x. 0.5 dropped the
// contract-name constructor but kept `suicide()`, the 2300-gas `.transfer()`
// stipend and, above all, wrapping arithmetic: the cap check, the holder counter
// and the balance updates are all unchecked (SWC-101, SWC-106).
pragma solidity 0.5.17;

contract CappedLegacyToken {
    string public name = "Capped Legacy";
    string public symbol = "CLT";
    uint8 public decimals = 18;

    address payable public owner;
    uint256 public cap;
    uint256 public totalSupply;
    uint256 public holderCount;

    mapping(address => uint256) public balances;
    mapping(address => bool) public isHolder;

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor(uint256 _cap) public {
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

    // VULNERABLE: the per-holder cap is enforced by an unchecked addition. An
    // `amount` close to 2**256 wraps `balanceOf(to) + amount` down below `cap`,
    // so the caller is told the mint is within the allowance when it is not.
    function exceedsCap(address to, uint256 amount) public view returns (bool) {
        return balanceOf(to) + amount > cap;
    }

    // VULNERABLE: the cap is checked with the wrapping helper above and the
    // balance itself is then updated with no overflow guard of any kind.
    function mint(address to, uint256 amount) public onlyOwner {
        require(!exceedsCap(to, amount), "cap exceeded");
        balances[to] += amount;
        totalSupply += amount;
        registerHolder(to);
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 value) public returns (bool) {
        require(balances[msg.sender] >= value, "insufficient");
        balances[msg.sender] -= value;
        balances[to] += value;
        registerHolder(to);
        emit Transfer(msg.sender, to, value);
        return true;
    }

    // VULNERABLE: unchecked increment. On 0.5.x nothing stops `holderCount` from
    // wrapping back to zero, and the registry that reads it then reports an empty
    // holder set for a fully subscribed token.
    function registerHolder(address who) internal {
        if (!isHolder[who]) {
            isHolder[who] = true;
            holderCount++;
        }
    }

    // VULNERABLE: unchecked decrement. Called once for an address that was never
    // counted and `holderCount` underflows to 2**256-1.
    function forgetHolder(address who) public onlyOwner {
        isHolder[who] = false;
        holderCount--;
    }

    // VULNERABLE: `.transfer()` forwards only the 2300-gas stipend; once `owner`
    // is a multisig with a non-trivial fallback this sweep stops working.
    function sweep(uint256 amount) public onlyOwner {
        owner.transfer(amount);
    }

    // VULNERABLE: `suicide()` with no access control — anyone can destroy the
    // token contract and forward its ether balance.
    function terminate() public {
        suicide(owner);
    }
}
