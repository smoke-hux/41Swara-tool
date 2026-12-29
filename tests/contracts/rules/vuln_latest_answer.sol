// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 24: the deprecated V2 aggregator API returns a price
// with no round metadata, so the consumer cannot detect a stale round at all.
pragma solidity 0.8.24;

interface IAggregatorV2 {
    function latestAnswer() external view returns (int256);
}

contract SpotConsumer {
    IAggregatorV2 public feed;

    function price() external view returns (int256) {
        return feed.latestAnswer();
    }
}
