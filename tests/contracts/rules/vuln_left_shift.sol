// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 23: a left shift by a RUNTIME amount truncates
// silently (checked arithmetic does not cover shifts), unlike `>>` which cannot overflow.
// Deliberately free of CLMM vocabulary so the catalogue rule -- not the CLMM detector --
// is the one under test.
pragma solidity 0.8.24;

contract BitPacker {
    function pack(uint256 field, uint256 offset) external pure returns (uint256 word) {
        word = field << offset;
    }
}
