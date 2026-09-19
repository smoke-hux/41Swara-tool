// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transfer(address,uint) external returns (bool); }
interface IERC3156FlashBorrower { function onFlashLoan(address,address,uint256,uint256,bytes calldata) external returns (bytes32); }
contract BalancerReceiver {
    address immutable vault;
    constructor(address v) { vault = v; }
    function receiveFlashLoan(IERC20[] memory tokens, uint256[] memory amounts, uint256[] memory feeAmounts, bytes memory userData) external {
        require(msg.sender == vault, "not vault");
        tokens[0].transfer(vault, amounts[0] + feeAmounts[0]);
    }
}
contract Lender {
    function flashLoan(IERC3156FlashBorrower receiver, address token, uint256 amount, bytes calldata data) external returns (bool) {
        IERC20(token).transfer(address(receiver), amount);
        require(receiver.onFlashLoan(msg.sender, token, amount, 0, data) == keccak256("ERC3156FlashBorrower.onFlashLoan"), "cb");
        return true;
    }
}
