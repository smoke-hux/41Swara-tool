// SPDX-License-Identifier: MIT
// Five tx.origin authorization shapes the one-line, left-side-only detector missed,
// each in its own function, followed by shapes that are NOT authorization.
pragma solidity ^0.8.20;

contract OriginAuth {
    address public owner;
    address public refundTo;
    mapping(address => bool) public isAdmin;
    event Paid(address who);

    constructor() {
        owner = msg.sender;
    }

    function reversed() external {
        if (owner != tx.origin) revert("nope");
        owner = address(0);
    }

    function keyed() external {
        require(isAdmin[tx.origin], "not admin");
        owner = address(0);
    }

    function aliased() external {
        address caller = tx.origin;
        require(caller == owner, "not owner");
        owner = address(0);
    }

    function multiline() external {
        require(
            tx.origin == owner,
            "not owner"
        );
        owner = address(0);
    }

    function _isOwner() internal view returns (bool) {
        return tx.origin == owner;
    }

    // --- not authorization: must stay silent for this rule ---

    function eoaOnly() external view returns (bool) {
        require(msg.sender == tx.origin, "eoa");
        return true;
    }

    function note() external {
        refundTo = tx.origin;
        emit Paid(tx.origin);
    }
}
