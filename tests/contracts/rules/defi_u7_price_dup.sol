// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Q {
    uint256 public price;
    uint256 public rate;
    function set(uint256 p) external { price = p; rate = p * 2; }
    function quote(uint256 amt) external view returns (uint256) {
        uint256 price2 = price;
        require(price2 >= 1, "min");
        return amt * 1e18 / price;
    }
}
