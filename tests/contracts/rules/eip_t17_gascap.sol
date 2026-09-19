// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract G {
    uint256 constant MIN_GAS = 20_000_000;
    function a(address t) external {
        require(gasleft() > MIN_GAS, "gas");
        (bool ok,) = t.call{gas: 30_000_000}("");
        require(ok);
    }
    function b() external view returns (bool) { return gasleft() < 0x2000000; }
    function c(address t) external { (bool ok,) = t.call{gas: 16_777_216}(""); require(ok); }
}
