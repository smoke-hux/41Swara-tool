// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface IERC3156FlashBorrower { function onFlashLoan(address, address, uint256, uint256, bytes calldata) external returns (bytes32); }
interface IERC20 { function transfer(address, uint256) external returns (bool); function transferFrom(address, address, uint256) external returns (bool); }
contract Lender {
    bytes32 public constant CALLBACK_SUCCESS = keccak256("ERC3156FlashBorrower.onFlashLoan");
    uint256 private _locked = 1;
    modifier nonReentrant() { require(_locked == 1); _locked = 2; _; _locked = 1; }
    function flashLoan(IERC3156FlashBorrower receiver, address token, uint256 amount, bytes calldata data) external nonReentrant returns (bool) {
        uint256 fee = amount / 1000;
        require(IERC20(token).transfer(address(receiver), amount), "t");
        require(receiver.onFlashLoan(msg.sender, token, amount, fee, data) == CALLBACK_SUCCESS, "cb");
        require(IERC20(token).transferFrom(address(receiver), address(this), amount + fee), "r");
        return true;
    }
}
