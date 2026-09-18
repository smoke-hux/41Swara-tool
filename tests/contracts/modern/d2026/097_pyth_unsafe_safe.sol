// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPyth, PythStructs} from "./pyth_sdk.sol";

/// Unsafe getter with a manual age bound, plus a confidence bound.
contract PythLendingSafe {
    IPyth public immutable pyth;
    bytes32 public immutable feedId;
    uint256 public constant MAX_AGE = 60;
    uint256 public constant MAX_CONF_BPS = 100;
    mapping(address => uint256) public collateral;

    constructor(IPyth p, bytes32 id) {
        pyth = p;
        feedId = id;
    }

    function collateralValue(address user) public view returns (uint256) {
        PythStructs.Price memory p = pyth.getPriceUnsafe(feedId);
        require(p.price > 0, "bad price");
        require(block.timestamp - p.publishTime <= MAX_AGE, "stale");
        uint256 px = uint256(uint64(p.price));
        require(uint256(p.conf) * 10_000 <= px * MAX_CONF_BPS, "uncertain");
        return collateral[user] * (px - p.conf);
    }
}
