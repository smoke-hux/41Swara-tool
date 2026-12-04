// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 tokenId) external;
}

// An ERC-721 safeTransferFrom hands control to the recipient before `sold` is written.
contract NftMarket {
    IERC721 public nft;
    mapping(uint256 => bool) public sold;

    function buy(uint256 id) external payable {
        nft.safeTransferFrom(address(this), msg.sender, id);
        sold[id] = true;
    }
}
