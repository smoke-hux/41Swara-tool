// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
contract NFT {
    mapping(uint256 => address) internal _owners;
    function _mint(address to, uint256 tokenId) internal {
        require(to != address(0), "ERC721: mint to the zero address");
        require(_owners[tokenId] == address(0), "exists");
        _owners[tokenId] = to;
    }
    function ownerOf(uint256 id) external view returns (address) { return _owners[id]; }
}
