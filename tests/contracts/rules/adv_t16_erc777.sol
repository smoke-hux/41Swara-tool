// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC777/IERC777Recipient.sol";
contract Sink is IERC777Recipient {
    event Received(address from, uint256 amount);
    function tokensReceived(address, address from, address, uint256 amount, bytes calldata, bytes calldata) external override {
        emit Received(from, amount);
    }
}
