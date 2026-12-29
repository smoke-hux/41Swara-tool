// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
contract Factory {
    address public owner;
    constructor() { owner = msg.sender; }
    function deploy(bytes memory code, bytes32 salt) external returns (address addr) {
        require(msg.sender == owner);
        assembly { addr := create2(0, add(code, 0x20), mload(code), salt) }
        require(addr != address(0));
    }
    function kill() external { require(msg.sender == owner); selfdestruct(payable(owner)); }
}
