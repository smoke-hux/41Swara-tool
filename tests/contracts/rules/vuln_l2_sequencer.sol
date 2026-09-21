// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 24: an Arbitrum deployment that reads a Chainlink feed
// without checking the rollup uptime feed first. The chain marker is in CODE, not a comment,
// because the analyzers see the stripped source.
pragma solidity 0.8.24;

interface AggregatorV3Interface {
    function latestRoundData()
        external
        view
        returns (uint80, int256, uint256, uint256, uint80);
}

contract ArbitrumLendingOracle {
    /// Arbitrum One.
    uint256 public constant EXPECTED_CHAIN_ID = 42161;

    AggregatorV3Interface public priceFeed;
    uint8 public constant PRICE_DECIMALS = 8;

    function collateralPrice() external view returns (int256 answer) {
        require(block.chainid == EXPECTED_CHAIN_ID, "wrong chain");
        uint256 updatedAt;
        (, answer, , updatedAt, ) = priceFeed.latestRoundData();
        require(block.timestamp - updatedAt < 3600, "stale");
        require(answer > 0, "bad price");
    }
}
