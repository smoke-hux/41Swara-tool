// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 40: the callback writes state and has no reentrancy
// guard. The recommended `require(msg.sender == pair)` must NOT switch the state-change
// detector off -- which it did, because the old test was `contains("=") && !contains("==")`.
pragma solidity 0.8.24;

contract FlashSwapper {
    address public pair;
    mapping(address => uint256) public owed;

    function uniswapV2Call(address sender, uint256 amount0, uint256 amount1, bytes calldata data)
        external
    {
        require(msg.sender == pair, "not pair");
        require(sender == address(this), "not self");
        owed[sender] = amount0 + amount1;
        data;
    }
}
