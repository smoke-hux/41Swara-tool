// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 47: the self-auth guard protects a generic DISPATCH
// entry point that runs arbitrary calldata in the account's own storage context, and the
// state sits in raw slot 0 with no ERC-7201 namespace.
pragma solidity 0.8.24;

contract Eip7702Delegate {
    address owner;
    uint256 nonce;

    function execute(bytes calldata data) external {
        require(msg.sender == address(this), "only self");
        nonce += 1;
        (bool ok, ) = owner.call(data);
        require(ok, "call failed");
    }
}
