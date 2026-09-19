// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Batcher {
    uint256 public x;
    function setX(uint256 v) external { x = v; }
    function multicall(bytes[] calldata data) external returns (bytes[] memory results) {
        results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory res) = address(this).delegatecall(data[i]);
            require(ok, "fail");
            results[i] = res;
        }
    }
}
