// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 26: a permit that takes a signature but NO deadline,
// so a leaked or intercepted signature stays valid forever.
pragma solidity 0.8.24;

contract TokenNoDeadline {
    mapping(address => mapping(address => uint256)) public allowance;
    address public signer;

    function permit(
        address owner,
        address spender,
        uint256 value,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encode(owner, spender, value));
        require(ecrecover(digest, v, r, s) == owner, "bad sig");
        allowance[owner][spender] = value;
    }
}
