// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 33: `uniswapV3FlashCallback` was not in the callback
// list at all. It passes no initiator, so the caller check is the whole defence -- and this
// one has none.
pragma solidity 0.8.24;

contract V3FlashTaker {
    mapping(address => uint256) public owed;

    function uniswapV3FlashCallback(uint256 fee0, uint256 fee1, bytes calldata data) external {
        owed[msg.sender] = fee0 + fee1;
        data;
    }
}
