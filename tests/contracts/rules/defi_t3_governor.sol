// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
abstract contract G {
    function proposalSnapshot(uint256) public view virtual returns (uint256);
    function _getVotes(address, uint256, bytes memory) internal view virtual returns (uint256);
    function castVote(uint256 proposalId, uint8 support) public returns (uint256) {
        return _castVote(proposalId, msg.sender, support, "");
    }
    function _castVote(uint256 proposalId, address account, uint8 support, string memory reason) internal returns (uint256) {
        uint256 weight = _getVotes(account, proposalSnapshot(proposalId), "");
        return weight;
    }
}
