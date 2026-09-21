// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Every form of the SWC-132 strict balance comparison. Forced ETH from selfdestruct
/// breaks all three the same way.
contract Settlement {
    uint256 public expectedTotal;
    uint256 public target;

    function settled() external view returns (bool) {
        bool s = address(this).balance == expectedTotal;
        return s;
    }

    function atTarget() external view returns (bool) {
        return address(this).balance == target;
    }

    function assertExact(uint256 amount) external view {
        require(address(this).balance == amount, "not exact");
    }
}
