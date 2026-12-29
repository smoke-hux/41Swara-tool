// SPDX-License-Identifier: MIT
// COVERAGE FIXTURE — the three rules registered only for Solidity 0.4.x:
// "Constructor as Function Name (0.4.x)" (NamingConventions), "Unprotected
// Suicide Function" (AccessControl, 0.4/0.5 only) and "transfer() Gas
// Limitation" (GasOptimization, 0.4/0.5/0.6 only).
pragma solidity 0.4.24;

contract LegacyCrowdsale {
    address public owner;
    address public wallet;
    uint256 public weiRaised;

    // Constructor as Function Name (0.4.x)
    function LegacyCrowdsale(address _wallet) public {
        owner = msg.sender;
        wallet = _wallet;
    }

    function contribute() public payable {
        weiRaised = weiRaised + msg.value;
    }

    // transfer() Gas Limitation
    function forwardFunds(uint256 amount) public {
        require(msg.sender == owner);
        wallet.transfer(amount);
    }

    // Unprotected Suicide Function
    function terminate() public {
        suicide(owner);
    }
}
