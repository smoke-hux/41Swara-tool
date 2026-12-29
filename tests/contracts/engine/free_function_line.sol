pragma solidity ^0.8.20;

function quote(uint256 amountIn, uint64 deadline) pure returns (uint256 out) {
    uint256 result = amountIn * 2;
}

contract Pool {
    uint256 public last;
    function poke(uint256 amountIn) external { last = quote(amountIn, 0); }
}
