// SPDX-License-Identifier: MIT
// COVERAGE FIXTURE — "Legacy Compiler Version (0.5.x)" is registered only for
// CompilerVersion V05, and the repository held no 0.5 file at all, so the rule
// had never been exercised. `suicide()` and the `.transfer()` gas rule are both
// still in scope at 0.5.
pragma solidity 0.5.17;

contract LegacyEscrow {
    address payable public owner;
    mapping(address => uint256) public owed;

    constructor() public {
        owner = msg.sender;
    }

    function record(address who, uint256 amount) public {
        require(msg.sender == owner, "not owner");
        owed[who] = amount;
    }

    // transfer() Gas Limitation
    function payOut(address payable who, uint256 amount) public {
        require(msg.sender == owner, "not owner");
        owed[who] = 0;
        who.transfer(amount);
    }

    // Unprotected Suicide Function
    function terminate() public {
        suicide(owner);
    }
}
