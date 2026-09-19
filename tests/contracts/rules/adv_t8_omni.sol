// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
contract N is ERC721, Ownable {
    uint256 public price;
    uint256 public nextId;
    constructor() ERC721("N","N") Ownable(msg.sender) {}
    function mint(address to) external onlyOwner {
        _safeMint(to, nextId++);
    }
    function setPrice(uint256 amount) external onlyOwner {
        price = amount;
    }
}
