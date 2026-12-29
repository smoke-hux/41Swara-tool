// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Ctx {
    function isTrustedForwarder(address forwarder) public view virtual returns (bool) {
        return true;
    }
    function _msgSender() internal view returns (address sender) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            assembly { sender := shr(96, calldataload(sub(calldatasize(), 20))) }
        } else {
            sender = msg.sender;
        }
    }
}
