// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 45: this contract IMPLEMENTS the ERC-777 transfer hook,
// which the token calls mid-transfer -- a real re-entry point, unlike merely importing
// IERC777 (which the old presence-only rule reported as Critical).
pragma solidity 0.8.24;

contract Erc777Pool {
    mapping(address => uint256) public balances;

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external {
        balances[from] += amount;
        operator;
        to;
        userData;
        operatorData;
    }
}
