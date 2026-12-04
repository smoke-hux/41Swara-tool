// SPDX-License-Identifier: MIT
// SAFE TWIN of pre08_v04_legacy_vuln.sol. Same era, same shape, written the way
// 0.4.22+ allows: the `constructor` keyword instead of the contract name, a pull
// payment released with `send` instead of a push `.transfer()`, and no `suicide()` at all.
pragma solidity 0.4.26;

contract SafeLegacyCrowdsale {
    address public owner;
    uint256 public weiRaised;

    mapping(address => uint256) public owed;

    constructor() public {
        owner = msg.sender;
    }

    function contribute() public payable {
        weiRaised = weiRaised + msg.value;
        owed[msg.sender] = owed[msg.sender] + msg.value;
    }

    function claim() public {
        uint256 amount = owed[msg.sender];
        require(amount > 0);
        owed[msg.sender] = 0;
        require(msg.sender.send(amount));
    }
}
