// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE — ERC-721 / ERC-1155 receiver hooks that only acknowledge receipt.
// Pattern under test: a contract that IMPLEMENTS `onERC721Received` /
// `onERC1155Received` / `onERC1155BatchReceived` by returning the selector (optionally
// behind a guard) is a token RECEIVER. It writes no state and makes no call inside the
// hook, so there is nothing for a malicious token to re-enter. The callback-reentrancy
// rules are about contracts that CALL OUT to a receiver, and about hooks that act.
// Every finding reported on this file is a suspected false positive.
pragma solidity 0.8.24;

interface IERC721Receiver {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external
        returns (bytes4);
}

interface IERC1155Receiver {
    function onERC1155Received(address operator, address from, uint256 id, uint256 value, bytes calldata data)
        external
        returns (bytes4);

    function onERC1155BatchReceived(
        address operator,
        address from,
        uint256[] calldata ids,
        uint256[] calldata values,
        bytes calldata data
    ) external returns (bytes4);
}

contract TokenHolder is IERC721Receiver, IERC1155Receiver {
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }
}

/// A holder that accepts tokens from one collection only: guard, then acknowledge.
contract GuardedHolder is IERC721Receiver {
    address public immutable collection;

    error UnexpectedCollection(address caller);

    constructor(address collection_) {
        require(collection_ != address(0), "zero collection");
        collection = collection_;
    }

    function onERC721Received(address, address, uint256, bytes calldata) external view returns (bytes4) {
        if (msg.sender != collection) {
            revert UnexpectedCollection(msg.sender);
        }
        return IERC721Receiver.onERC721Received.selector;
    }
}
