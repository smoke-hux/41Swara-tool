// SPDX-License-Identifier: MIT
// REVIEW GUARD 5: a PARAMETER named `auth` (or `restricted`, or `onlyOwnerTarget`) is not
// an access-control modifier. Only the modifier position of the header counts.
pragma solidity 0.8.24;

contract Registry {
    mapping(address => bool) public admins;
    address public restrictedTarget;
    address public onlyOwnerTarget;

    // VULNERABLE: anyone can make any address an admin.
    function setAdmin(address auth) external {
        admins[auth] = true;
    }

    // VULNERABLE: anyone can set it.
    function setRestricted(address restricted) external {
        restrictedTarget = restricted;
    }

    // VULNERABLE: the parameter name merely starts with "only".
    function setOnlyOwnerTarget(address onlyOwnerTarget_) external {
        onlyOwnerTarget = onlyOwnerTarget_;
    }
}
