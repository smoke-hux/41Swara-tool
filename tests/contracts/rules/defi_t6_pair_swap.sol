// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pair {
    uint112 private reserve0; uint112 private reserve1;
    uint private unlocked = 1;
    modifier lock() { require(unlocked == 1); unlocked = 0; _; unlocked = 1; }
    function getReserves() public view returns (uint112, uint112) { return (reserve0, reserve1); }
    function swap(uint amount0Out, uint amount1Out, address to, bytes calldata data) external lock {
        require(amount0Out > 0 || amount1Out > 0, "INSUFFICIENT_OUTPUT_AMOUNT");
        emit Swap(msg.sender, 0, amount0Out, to);
    }
    event Swap(address indexed sender, uint amount0In, uint amount0Out, address indexed to);
}
