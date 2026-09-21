// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface AggregatorV3Interface { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract Normalizer {
    AggregatorV3Interface public immutable feed;
    constructor(AggregatorV3Interface f) { feed = f; }
    function priceE18() external view returns (uint256) {
        (uint80 roundId, int256 answer, , uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();
        require(answer > 0 && updatedAt > block.timestamp - 1 hours && answeredInRound >= roundId, "stale");
        return uint256(answer) * 1e18 / 1e8;
    }
    function rate(uint256 amount, uint256 b, uint256 c) external pure returns (uint256 r) {
        r = amount / (b * c);
    }
}
