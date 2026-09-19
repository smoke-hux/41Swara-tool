// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Permit {
    bytes32 public DOMAIN_SEPARATOR;
    address public owner;
    constructor(address o) {
        require(o != address(0), "zero");
        owner = o;
        DOMAIN_SEPARATOR = keccak256(abi.encode(keccak256("EIP712Domain(string name,address verifyingContract)"), keccak256("P"), address(this)));
    }
}
