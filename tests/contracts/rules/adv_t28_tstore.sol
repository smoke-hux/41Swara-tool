// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Guard {
    bytes32 private constant REENTRANCY_GUARD_STORAGE = 0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00;
    uint256 public counter;
    modifier nonReentrant() {
        bytes32 slot = REENTRANCY_GUARD_STORAGE;
        bool entered;
        assembly {
            entered := tload(slot)
            tstore(slot, 1)
        }
        require(!entered, "reentrant");
        _;
        assembly {
            tstore(slot, 0)
        }
    }
    function bump() external nonReentrant { counter++; }
}
