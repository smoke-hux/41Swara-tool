// SPDX-License-Identifier: MIT
// FALSE-POSITIVE FIXTURE for issue #10 item 25: comparing block.timestamp against a
// caller-supplied deadline is the expiry check the scanner recommends elsewhere.
pragma solidity 0.8.24;

contract DeadlineRouter {
    function tradeWithExpiry(uint256 amountIn, uint256 minOut, uint256 deadline)
        external
        pure
        returns (uint256 amountOut)
    {
        require(block.timestamp <= deadline, "expired");
        amountOut = amountIn;
        require(amountOut >= minOut, "slippage");
    }

    function stillValid(uint256 expiry) external view returns (bool) {
        return block.timestamp < expiry;
    }

    function window(uint256 startTime) external view returns (bool) {
        return block.timestamp <= startTime + 2 days;
    }
}
