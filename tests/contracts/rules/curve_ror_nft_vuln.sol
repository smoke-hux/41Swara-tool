// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 id) external;
}

// An ERC-721 safeTransferFrom calls onERC721Received on the receiver: control leaves the
// contract while the price it quotes is about to change.
contract NftVault {
    IERC721 public nft;
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    function getPrice() public view returns (uint256) {
        return totalShares == 0 ? 1e18 : address(this).balance * 1e18 / totalShares;
    }

    function withdraw(uint256 id) external {
        uint256 price = getPrice();
        nft.safeTransferFrom(address(this), msg.sender, id);
        shares[msg.sender] -= price;
        totalShares -= price;
    }
}
