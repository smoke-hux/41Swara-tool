// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC721/IERC721.sol";
contract Escrow {
    IERC721 public immutable nft;
    mapping(uint256 => address) public depositor;
    constructor(IERC721 n) { nft = n; }
    function deposit(uint256 id) external {
        nft.transferFrom(msg.sender, address(this), id);
        depositor[id] = msg.sender;
    }
}
