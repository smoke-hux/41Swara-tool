// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
contract Ctx {
    address transient caller;
    function enter(address who) external {
        caller = who;
        _run();
    }
    function _run() internal {}
    function other() external pure returns (address) {
        address caller = address(0);
        return caller;
    }
}
