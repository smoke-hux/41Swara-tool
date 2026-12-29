// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 33: an ERC-3156 callback that checks neither the
// caller nor the initiator, so anyone can drive it through the pool.
pragma solidity 0.8.24;

contract NaiveBorrower {
    mapping(address => uint256) public debt;

    function onFlashLoan(
        address initiator,
        address token,
        uint256 amount,
        uint256 fee,
        bytes calldata data
    ) external returns (bytes32) {
        debt[token] += amount + fee;
        data;
        initiator;
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
