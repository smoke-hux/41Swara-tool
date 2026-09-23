// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Registry {
    mapping(address => address) private _tokenOwner;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // Not-yet-registered (uniqueness) check on a mapping slot: `== address(0)` is right.
    function setTokenOwner(address token, address _owner) external {
        require(msg.sender == owner, "not owner");
        require(_tokenOwner[_owner] == address(0), "Existing token have owner");
        _tokenOwner[_owner] = token;
    }

    // Inverted: a parameter REQUIRED to be the zero address.
    function setOwner(address newOwner) external {
        require(msg.sender == owner, "not owner");
        require(newOwner == address(0), "invalid owner");
        owner = newOwner;
    }
}
