// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract O {
    bytes32 public constant ORACLE_ROLE = keccak256("ORACLE_ROLE");
    uint256 public price;
    modifier onlyRole(bytes32 r) { _; }
    function updatePrice(uint256 p) external onlyRole(ORACLE_ROLE) {
        require(p > 0);
        price = p;
    }
}
