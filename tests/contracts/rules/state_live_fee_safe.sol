// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface ISettings {
    function buyerFee() external view returns (uint256);
    function feeRecipient() external view returns (address);
}

// Snapshots the fee into the record at creation.
contract SnapshotMarket {
    struct Listing {
        address seller;
        uint256 price;
        uint256 listTime;
        uint256 buyerFee;
        bool active;
    }
    ISettings public settings;
    mapping(uint256 => Listing) public listings;
    uint256 public nextId;

    function list(uint256 price) external returns (uint256 id) {
        id = nextId++;
        listings[id] = Listing({
            seller: msg.sender,
            price: price,
            listTime: block.timestamp,
            buyerFee: settings.buyerFee(),
            active: true
        });
    }

    function buy(uint256 id) external returns (uint256 total) {
        Listing storage l = listings[id];
        require(l.active, "inactive");
        l.active = false;
        total = l.price + (l.price * l.buyerFee) / 10_000;
    }
}

// No creation timestamp on the record: nothing says when the fee should have been fixed.
contract Order {
    struct Ticket {
        address owner;
        uint256 amount;
    }
    ISettings public settings;
    mapping(uint256 => Ticket) public tickets;

    function redeem(uint256 id) external returns (uint256 net) {
        Ticket storage t = tickets[id];
        net = t.amount - (t.amount * settings.buyerFee()) / 10_000;
    }
}

// Views quote the live fee, and a fee's DESTINATION is not a fee amount.
contract Quotes {
    struct Listing {
        uint256 price;
        uint256 listTime;
    }
    ISettings public settings;
    mapping(uint256 => Listing) public listings;

    function quote(uint256 id) external view returns (uint256) {
        Listing storage l = listings[id];
        return l.price + (l.price * settings.buyerFee()) / 10_000;
    }

    function sweep(uint256 id) external returns (address to) {
        Listing storage l = listings[id];
        l.price = 0;
        to = settings.feeRecipient();
    }
}
