// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// OpenZeppelin ERC1155's internal transfer helper. The DECLARATION hands nothing to a
/// receiver; only a call site does.
contract ERC1155Like {
    mapping(uint256 => mapping(address => uint256)) private _balances;

    function _safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes memory data) internal virtual {
        _balances[id][from] -= amount;
        _balances[id][to] += amount;
        _check(from, to, id, amount, data);
    }

    function _check(address, address, uint256, uint256, bytes memory) private {}
}
