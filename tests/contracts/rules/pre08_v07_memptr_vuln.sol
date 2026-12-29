// SPDX-License-Identifier: MIT
// COVERAGE FIXTURE — "Free Memory Pointer Corruption" is registered only for
// CompilerVersion V07. The `.transfer()` gas rule is NOT in scope at 0.7 (it is
// registered for 0.4/0.5/0.6 only), which the test asserts alongside.
pragma solidity 0.7.6;

contract MemoryScribbler {
    address payable public sink;

    constructor(address payable _sink) {
        sink = _sink;
    }

    // Free Memory Pointer Corruption: 0x40 is overwritten with the START of the
    // scratch area instead of being advanced past the two words just written, so
    // the next allocation hands back memory this function is still using.
    function encodeClaim(address who, uint256 amount) public pure returns (bytes memory out) {
        assembly {
            let free := mload(0x40)
            mstore(free, who)
            mstore(add(free, 0x20), amount)
            mstore(0x40, free)
            out := free
        }
    }

    // The 0.4/0.5/0.6-only `.transfer()` gas rule must NOT be registered here.
    function payOut(uint256 amount) public {
        require(msg.sender == sink, "not sink");
        sink.transfer(amount);
    }
}
