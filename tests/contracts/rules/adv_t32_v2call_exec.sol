// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC3156FlashBorrower { function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32); }
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract Lender {
    bytes32 constant CALLBACK_SUCCESS = keccak256("ERC3156FlashBorrower.onFlashLoan");
    uint256 public totalFees;
    function flashLoan(IERC3156FlashBorrower receiver, IERC20 token, uint256 amount, bytes calldata data) external returns (bool) {
        uint256 fee = amount / 1000;
        require(token.transfer(address(receiver), amount));
        require(receiver.onFlashLoan(msg.sender, address(token), amount, fee, data) == CALLBACK_SUCCESS, "cb");
        require(token.transferFrom(address(receiver), address(this), amount + fee));
        totalFees += fee;
        return true;
    }
}
