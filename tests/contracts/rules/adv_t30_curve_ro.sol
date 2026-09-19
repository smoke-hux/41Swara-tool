// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
contract Treasury {
    using SafeERC20 for IERC20;
    address public owner;
    constructor() { owner = msg.sender; }
    function sweep(IERC20 token) external {
        require(msg.sender == owner);
        token.safeTransfer(owner, token.balanceOf(address(this)));
    }
}
