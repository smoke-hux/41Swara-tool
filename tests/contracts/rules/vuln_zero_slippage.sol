// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 40: the minimum-output argument really is the literal
// 0, so the swap is guaranteed sandwichable. `contains("0,")` used to match `1000,` too.
pragma solidity 0.8.24;

interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory);
}

contract Zapper {
    IRouter public router;

    function zap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp);
    }
}
