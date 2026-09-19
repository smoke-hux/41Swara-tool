pragma solidity ^0.8.20;

// The control case: a guard that really checks the caller must stay suppressed.
contract Guarded {
    address public owner;
    address public admin;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setAdmin(address a) external onlyOwner {
        admin = a;
    }
}
