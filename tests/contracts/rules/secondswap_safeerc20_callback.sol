// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

interface ISetting {
    function usdt() external view returns (IERC20);
    function feeCollector() external view returns (address);
}

// SecondSwap Marketplace: SafeERC20's safeTransferFrom is an ERC-20 transfer, no hook.
contract Marketplace {
    using SafeERC20 for IERC20;

    ISetting public setting;
    mapping(uint256 => uint256) public remaining;
    uint256 public penalties;

    function unlist(uint256 id, uint256 fee) external {
        (setting.usdt()).safeTransferFrom(
            msg.sender,
            setting.feeCollector(),
            fee
        );
        penalties += fee;
        remaining[id] = 0;
    }

    function buy(address currency, uint256 id, uint256 amount) external {
        IERC20(currency).safeTransferFrom(msg.sender, address(this), amount);
        remaining[id] -= amount;
    }
}
