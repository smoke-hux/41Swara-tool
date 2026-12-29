// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
contract NFT {
    mapping(uint256 => address) internal _owners;
    function _safeMint(address to, uint256 id) internal {
        _owners[id] = to;
        if (to.code.length > 0) {
            try IERC721Receiver(to).onERC721Received(msg.sender, address(0), id, "") returns (bytes4 retval) {
                require(retval == IERC721Receiver.onERC721Received.selector, "bad");
            } catch { revert("bad"); }
        }
    }
    function ownerOf(uint256 id) external view returns (address) { return _owners[id]; }
}
