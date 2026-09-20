// SPDX-License-Identifier: MIT
// SAFE TWIN of pre08_v07_memptr_vuln.sol: the assembly block READS the free
// memory pointer and never writes to 0x40, which is the shape the rule is
// supposed to leave alone.
pragma solidity 0.7.6;

contract MemoryReader {
    function lengthOf(bytes memory payload) public pure returns (uint256 len) {
        assembly {
            let free := mload(0x40)
            len := mload(payload)
            mstore(free, len)
        }
    }
}
