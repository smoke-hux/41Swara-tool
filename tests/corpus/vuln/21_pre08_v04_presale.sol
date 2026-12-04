// SPDX-License-Identifier: MIT
// EXPECT: PragmaIssues, NamingConventions, AccessControl, GasOptimization
// EXPECT: ArithmeticIssues
// VULN CORPUS CASE — a 2017-era token presale as they were actually written: the
// contract name doubles as the constructor, `suicide()` is the kill switch, ether
// leaves through `.transfer()`, and every multiplication, addition and subtraction
// runs on a compiler with no overflow checks and no SafeMath anywhere (SWC-101,
// SWC-106, SWC-118).
pragma solidity 0.4.24;

contract VintagePresale {
    address public owner;
    address public wallet;

    uint256 public rate;
    uint256 public cap;
    uint256 public weiRaised;
    uint256 public bonusPool;

    mapping(address => uint256) public contributions;
    mapping(address => uint256) public credited;

    event Purchase(address indexed buyer, uint256 weiAmount, uint256 tokens);

    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }

    // VULNERABLE: 0.4.x names the constructor after the contract. Rename the
    // contract, or typo the function, and this stops being a constructor and
    // becomes a public entry point anyone may call to take ownership.
    function VintagePresale(uint256 _rate, address _wallet) public {
        owner = msg.sender;
        rate = _rate;
        wallet = _wallet;
        cap = 30000 ether;
    }

    // VULNERABLE: `weiAmount * rate` is unchecked multiplication on 0.4.x. A
    // purchase large enough to wrap the product mints a tiny token figure for a
    // large payment — or, with an owner-set `rate`, an enormous one for a wei.
    function buyTokens() public payable {
        uint256 weiAmount = msg.value;
        uint256 tokens = weiAmount * rate;
        contributions[msg.sender] = weiAmount;
        credited[msg.sender] = tokens;
        weiRaised = weiRaised + weiAmount;
        emit Purchase(msg.sender, weiAmount, tokens);
    }

    // VULNERABLE: unchecked addition. A `bonus` near 2**256 wraps the sum down to
    // a small number, and the allocation check below is then passed trivially.
    function allocateBonus(address buyer, uint256 base, uint256 bonus) public onlyOwner {
        uint256 total = base + bonus;
        require(total <= bonusPool);
        credited[buyer] = total;
    }

    // VULNERABLE: unchecked subtraction. `amount` greater than the recorded
    // contribution underflows `remaining` to ~2**256, so the refund accounting is
    // left believing the buyer is still owed the whole supply.
    function refund(uint256 amount) public {
        uint256 deposited = contributions[msg.sender];
        uint256 remaining = deposited - amount;
        contributions[msg.sender] = remaining;
        msg.sender.transfer(amount);
    }

    // VULNERABLE: `.transfer()` forwards only the 2300-gas stipend, so once the
    // sale wallet becomes a contract with a non-trivial fallback the proceeds can
    // never be forwarded at all.
    function forwardFunds(uint256 amount) public onlyOwner {
        wallet.transfer(amount);
    }

    // VULNERABLE: `suicide()` has no access control, so anyone can destroy the
    // sale and send its entire balance to the owner's address.
    function terminate() public {
        suicide(owner);
    }
}
