// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SecondSwap doesFunctionExist shape: a probe with staticcall cannot change state or
// re-enter, whatever the target.
contract Probe {
    function doesFunctionExist(address target, string memory sig) public view returns (bool) {
        bytes4 selector = bytes4(keccak256(bytes(sig)));
        (bool success, ) = target.staticcall(abi.encodeWithSelector(selector));
        return success;
    }
}
