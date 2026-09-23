// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Forwarder {
    function forward(address target, bytes calldata data) external payable returns (bool) {
        (bool success, ) = target.call{value: msg.value}(data);
        return success;
    }
}
