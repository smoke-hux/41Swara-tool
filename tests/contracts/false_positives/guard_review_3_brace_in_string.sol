// SPDX-License-Identifier: MIT
// REVIEW GUARD 3: a brace inside a string literal must not unbalance the block matcher.
// `emit Log("{")` in the unguarded setter used to make its block never close, so the
// function was not indexed, its finding was judged at contract level, and the
// neighbour's `onlyOwner` excused it. On-chain-metadata contracts hit this constantly.
pragma solidity 0.8.24;

contract Metadata {
    address public owner = msg.sender;
    string public base;
    uint256 public price;

    event Log(string what);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setBase(string calldata next) external onlyOwner {
        base = next;
    }

    // VULNERABLE: no guard; the literal braces are data, not blocks.
    function setPrice(uint256 next) external {
        emit Log("{");
        price = next;
        emit Log('{"name":"');
    }

    function tokenURI(uint256 id) external view returns (string memory) {
        return string(abi.encodePacked(base, '{"id":', _toString(id), "}"));
    }

    function _toString(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        bytes memory buf = new bytes(78);
        uint256 len;
        while (v != 0) {
            buf[len++] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
        bytes memory out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = buf[len - 1 - i];
        }
        return string(out);
    }
}
