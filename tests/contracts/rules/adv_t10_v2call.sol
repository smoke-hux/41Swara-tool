// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IUniswapV2Factory { function getPair(address,address) external view returns (address); }
contract Arb {
    address public immutable factory;
    constructor(address f) { factory = f; }
    function uniswapV2Call(address sender, uint256 amount0, uint256 amount1, bytes calldata data) external {
        address token0 = address(0);
        address token1 = address(1);
        require(msg.sender == IUniswapV2Factory(factory).getPair(token0, token1), "not pair");
        require(sender == address(this), "not self");
        (amount0, amount1, data);
    }
}
