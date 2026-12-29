pragma solidity ^0.8.20;

contract Roll {
    uint256 public seed;

    function roll() external returns (uint256) {
        seed = 7
            * uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % 100;
        return seed;
    }
}
