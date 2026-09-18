// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IPyth, PythStructs} from "./pyth_sdk.sol";

/// Lending market pricing collateral from a possibly days-old Pyth price.
contract PythLendingVuln {
    IPyth public immutable pyth;
    bytes32 public immutable feedId;
    mapping(address => uint256) public collateral;

    constructor(IPyth p, bytes32 id) {
        pyth = p;
        feedId = id;
    }

    // VULNERABLE: unsafe getter, the age field is never read anywhere.
    function collateralValue(address user) public view returns (uint256) {
        PythStructs.Price memory p = pyth.getPriceUnsafe(feedId);
        require(p.price > 0, "bad price");
        return collateral[user] * uint256(uint64(p.price));
    }
}
