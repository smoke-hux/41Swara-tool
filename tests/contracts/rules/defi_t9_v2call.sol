// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Arb {
    address public pair;
    mapping(address => uint) public balances;
    function uniswapV2Call(address sender, uint amount0, uint amount1, bytes calldata data) external {
        require(msg.sender == pair, "bad pair");
        balances[sender] += amount0;
    }
}
contract Arb2 {
    address public pair;
    mapping(address => uint) public balances;
    function uniswapV2Call(address sender, uint amount0, uint amount1, bytes calldata data) external {
        require(msg.sender != address(0), "bad pair");
        balances[sender] += amount0;
    }
}
