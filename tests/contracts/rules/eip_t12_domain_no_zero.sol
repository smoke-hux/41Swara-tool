// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Permit {
    bytes32 public DOMAIN_SEPARATOR;
    constructor() {
        uint256 chainId;
        assembly { chainId := chainid() }
        DOMAIN_SEPARATOR = keccak256(abi.encode(keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"), keccak256("P"), chainId, address(this)));
    }
}
