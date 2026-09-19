// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Box {
    bytes32 internal constant _IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function upgradeTo(address newImpl) external onlyOwner {
        assembly { sstore(_IMPLEMENTATION_SLOT, newImpl) }
    }
}
