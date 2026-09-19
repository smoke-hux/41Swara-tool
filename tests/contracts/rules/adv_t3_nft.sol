// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
contract MyNFT is ERC721, Ownable {
    uint256 public nextId;
    uint256 public constant MAX_SUPPLY = 1000;
    constructor() ERC721("N","N") Ownable(msg.sender) {}
    function mint(address to) external onlyOwner {
        require(nextId < MAX_SUPPLY, "cap");
        _safeMint(to, nextId++);
    }
}
