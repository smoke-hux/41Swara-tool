// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// OpenZeppelin ERC1155's internal transfer helpers. Both hand control to the recipient
/// through onERC1155Received before the caller finishes.
contract Bridge {
    mapping(address => uint256) public credited;

    function withdrawOne(address from, address to, uint256 id, uint256 amount) external {
        _safeTransferFrom(from, to, id, amount, "");
        credited[to] += amount;
    }

    function withdrawMany(address from, address to, uint256[] memory ids, uint256[] memory amounts)
        external
    {
        _safeBatchTransferFrom(from, to, ids, amounts, "");
        credited[to] += 1;
    }

    function _safeTransferFrom(address, address, uint256, uint256, bytes memory) internal {}

    function _safeBatchTransferFrom(
        address,
        address,
        uint256[] memory,
        uint256[] memory,
        bytes memory
    ) internal {}
}
