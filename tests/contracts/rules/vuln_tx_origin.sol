// SPDX-License-Identifier: MIT
// DEDUP FIXTURE for issue #10 item 41: `require(tx.origin == owner)` used to produce three
// findings (two regex rules plus the TxOriginAuth detector). Exactly one must remain.
pragma solidity 0.8.24;

contract Phishable {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function withdrawAll(address payable to) external {
        require(tx.origin == owner, "not owner");
        to.transfer(address(this).balance);
    }
}
