// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface IERC20Permit { function permit(address, address, uint256, uint256, uint8, bytes32, bytes32) external; function transferFrom(address, address, uint256) external returns (bool); }
contract Depositor {
    IERC20Permit public token;
    mapping(address => uint256) public bal;
    function depositWithPermit(uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        try token.permit(msg.sender, address(this), value, deadline, v, r, s) {} catch {}
        require(token.transferFrom(msg.sender, address(this), value), "tf");
        bal[msg.sender] += value;
    }
}
