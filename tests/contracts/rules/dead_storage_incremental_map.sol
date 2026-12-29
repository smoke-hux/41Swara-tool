// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for "Potential Storage DoS via Incremental Mapping". The old pattern
// wanted the `mapping(..)` DECLARATION and the `[++counter]` write on one physical line
// of a single-line rule, which cannot happen in Solidity: the declaration is at contract
// scope and the write is inside a function.
pragma solidity 0.8.24;

contract Raffle {
    uint256 public n;
    uint256 public m;
    mapping(uint256 => address) public participants;
    mapping(uint256 => uint256) public stakes;

    function join() external payable {
        participants[++n] = msg.sender;
        stakes[++m] += msg.value;
    }
}
