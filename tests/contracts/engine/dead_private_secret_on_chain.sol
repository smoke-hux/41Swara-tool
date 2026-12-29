// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// `private` is a visibility keyword, not encryption: the slot is still readable with
/// `eth_getStorageAt`. This is the shape the rule exists to correct, and the shape it
/// was suppressed on.
contract PasswordStore {
    address private s_owner;
    string private s_password;

    constructor() {
        s_owner = msg.sender;
    }

    function setPassword(string memory newPassword) external {
        s_password = newPassword;
    }
}
