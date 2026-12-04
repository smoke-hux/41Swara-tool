// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/AccessControl.sol";

/// DEFAULT_ADMIN_ROLE reaches the token supply directly, with no MINTER_ROLE in between.
/// The rule's premise IS the `onlyRole(DEFAULT_ADMIN_ROLE)` on the signature.
contract OverPrivilegedAdmin is AccessControl {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    function mintTo(address to, uint256 amount) external onlyRole(DEFAULT_ADMIN_ROLE) {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}
