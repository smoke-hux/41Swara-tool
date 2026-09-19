// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.8.20;
contract R {
    uint256 public total;
    function add(uint256 a, uint256 b) external {
        uint256 c = a + b;
        total = c;
    }
}
