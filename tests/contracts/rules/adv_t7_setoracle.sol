// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/access/AccessControl.sol";
contract Vault is AccessControl {
    bytes32 public constant ADMIN = keccak256("ADMIN");
    address public oracle;
    address public implementation;
    function setOracle(address o) external onlyRole(ADMIN) {
        require(o != address(0));
        oracle = o;
    }
}
