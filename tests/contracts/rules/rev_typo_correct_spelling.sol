// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    /// `Deposited` is spelled CORRECTLY. As a bare substring alternation it matched the
    /// `Deposite` typo entry, so the event and every `emit` beside it were reported.
    event Deposited(address indexed who, uint256 amount);

    /// A real typo, which must still be reported.
    function recieve() external payable {
        emit Deposited(msg.sender, msg.value);
    }
}
