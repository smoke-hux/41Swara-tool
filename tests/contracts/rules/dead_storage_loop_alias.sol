// SPDX-License-Identifier: MIT
// FALSE-POSITIVE TWIN: the ONLY shape the old pattern matched was a local storage ALIAS
// (`mapping(..) storage ptr = ..`) declared inside a loop, which is a gas optimisation,
// not a DoS. Filling a MEMORY array in a loop is not a storage write either.
pragma solidity 0.8.24;

contract Aliaser {
    struct Info {
        uint256 amount;
    }

    mapping(address => Info) internal infos;

    function tally(address[] calldata users) external view returns (uint256[] memory out) {
        out = new uint256[](users.length);
        for (uint256 i = 0; i < users.length; i++) {
            mapping(address => Info) storage ptr = infos;
            out[i] = ptr[users[i]].amount;
        }
    }
}
