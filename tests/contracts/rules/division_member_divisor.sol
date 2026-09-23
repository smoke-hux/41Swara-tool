// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Pricing {
    struct Listing {
        uint256 total;
        uint256 pct;
    }
    mapping(uint256 => Listing) internal listings;

    // Divisor is the member `listing.total`, not `listing`: reported Low under that name.
    function discounted(uint256 id, uint256 amount) external view returns (uint256) {
        Listing storage listing = listings[id];
        return (amount * listing.pct) / listing.total;
    }

    // The same division behind a zero check on the member: not reported.
    function checked(uint256 id, uint256 amount) external view returns (uint256) {
        Listing storage listing = listings[id];
        require(listing.total > 0, "empty");
        return (amount * listing.pct) / listing.total;
    }
}
