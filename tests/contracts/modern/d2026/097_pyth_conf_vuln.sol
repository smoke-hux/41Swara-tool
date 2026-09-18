// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPyth, PythStructs} from "./pyth_sdk.sol";

/// Fresh price, but the confidence interval is ignored.
contract PythPerpVuln {
    IPyth public immutable pyth;
    bytes32 public immutable feedId;

    constructor(IPyth p, bytes32 id) {
        pyth = p;
        feedId = id;
    }

    function markPrice() public view returns (uint256) {
        PythStructs.Price memory p = pyth.getPriceNoOlderThan(feedId, 30);
        require(p.price > 0, "bad price");
        return uint256(uint64(p.price));
    }
}
