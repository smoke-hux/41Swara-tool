// SPDX-License-Identifier: MIT
// VERSION-GATE TWIN of pre08_v07_memptr_vuln.sol: the identical assembly block on
// Solidity 0.8, where the "Free Memory Pointer Corruption" rule is not registered.
pragma solidity 0.8.24;

contract MemoryScribbler08 {
    function encodeClaim(address who, uint256 amount) public pure returns (bytes memory out) {
        assembly {
            let free := mload(0x40)
            mstore(free, who)
            mstore(add(free, 0x20), amount)
            mstore(0x40, free)
            out := free
        }
    }
}
