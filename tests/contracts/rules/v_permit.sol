// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IERC20Permit { function permit(address o, address s, uint256 v, uint256 d, uint8 v8, bytes32 r, bytes32 s_) external; }
contract P {
    mapping(address => uint256) public nonces;
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        nonces[owner]++;
    }
    function pull(IERC20Permit t, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        t.permit(msg.sender, address(this), 1, deadline, v, r, s);
    }
}
