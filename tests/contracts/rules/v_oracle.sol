// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface AggregatorV3Interface { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract O {
    AggregatorV3Interface feed;
    function price() external view returns (int256) {
        (uint80 rid, int256 answer, , uint256 updatedAt, uint80 air) = feed.latestRoundData();
        require(updatedAt > block.timestamp - 3600, "stale");
        require(answer > 0, "neg");
        return answer;
    }
}
