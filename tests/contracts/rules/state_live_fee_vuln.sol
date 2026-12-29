// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface ISettings {
    function buyerFee() external view returns (uint256);
    function feeCollector() external view returns (address);
}

contract Market {
    struct Listing {
        address seller;
        uint256 price;
        uint256 listTime;
        bool active;
    }
    address public admin;
    ISettings public settings;
    uint256 public penaltyFee;
    mapping(uint256 => Listing) public listings;
    uint256 public nextId;

    function setPenaltyFee(uint256 fee) external {
        require(msg.sender == admin, "admin");
        penaltyFee = fee;
    }

    function list(uint256 price) external returns (uint256 id) {
        id = nextId++;
        listings[id] = Listing({seller: msg.sender, price: price, listTime: block.timestamp, active: true});
    }

    function cancel(uint256 id) external returns (uint256 charged) {
        Listing storage l = listings[id];
        require(l.seller == msg.sender && l.active, "seller");
        l.active = false;
        charged = penaltyFee; // 41S-107: current fee, not the listing-time fee
    }

    function buy(uint256 id) external returns (uint256 total) {
        Listing storage l = listings[id];
        require(l.active, "inactive");
        l.active = false;
        total = l.price + (l.price * settings.buyerFee()) / 10_000; // 41S-107
    }
}
