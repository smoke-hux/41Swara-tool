// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract R {
    mapping(bytes32 => mapping(address => bool)) private _roles;
    bytes32 public constant OPERATOR_ROLE = keccak256("OP");

    modifier onlyRole(bytes32 role) { require(_roles[role][msg.sender], "no"); _; }
    function getRoleAdmin(bytes32) public pure returns (bytes32) { return bytes32(0); }
    function _grantRole(bytes32 role, address account) internal { _roles[role][account] = true; }

    // 1. The OZ primitive itself -- must NOT be reported.
    function grantRole(bytes32 role, address account) public virtual onlyRole(getRoleAdmin(role)) {
        _grantRole(role, account);
    }

    // 2. Application-level grant with NO validation -- MUST be reported.
    function addOperator(address account) external onlyRole(OPERATOR_ROLE) {
        _grantRole(OPERATOR_ROLE, account);
    }

    // 3. Application-level grant WITH validation -- must NOT be reported.
    function addAuditor(address account) external onlyRole(OPERATOR_ROLE) {
        require(account != address(0), "zero");
        _grantRole(OPERATOR_ROLE, account);
    }
}
