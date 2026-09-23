// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

// SecondSwap unlistVesting shape: a balance check next to a SafeERC20 pull. ERC-20 has no
// receiver hook, so no reentrancy window opens.
contract PenaltyPull {
    using SafeERC20 for IERC20;
    IERC20 public usdt;
    address public collector;
    uint256 public penalty;

    function unlist() external {
        require(usdt.balanceOf(msg.sender) >= penalty, "penalty");
        usdt.safeTransferFrom(msg.sender, collector, penalty);
    }
}
