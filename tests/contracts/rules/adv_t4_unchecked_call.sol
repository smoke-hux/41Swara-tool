// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Caller {
    address public owner;
    constructor() { owner = msg.sender; }
    function exec(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        (bool success, bytes memory ret) =
            target.call(data);
        require(success, "call failed");
        return ret;
    }
}
