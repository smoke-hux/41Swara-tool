// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface AggregatorV3Interface { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); function decimals() external view returns (uint8); }
contract P {
    AggregatorV3Interface public priceFeed;
    uint256 constant HEARTBEAT = 3600;
    function getPrice() public view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = priceFeed.latestRoundData();
        require(answer > 0, "bad");
        require(block.timestamp - updatedAt <= HEARTBEAT, "stale");
        return uint256(answer) * 10 ** (18 - priceFeed.decimals());
    }
    fallback() external payable {}
}
