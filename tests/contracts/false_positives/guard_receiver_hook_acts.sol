// SPDX-License-Identifier: MIT
// OVER-SUPPRESSION GUARD for ERC-721 receiver hooks.
//
// A hook that only returns its selector is not a reentrancy surface and is no longer
// reported. A hook that ACTS -- writes state, makes calls -- still is: whoever calls
// `onERC721Received` (any contract, not just a real NFT) drives that logic.
pragma solidity 0.8.24;

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 tokenId) external;
    function ownerOf(uint256 tokenId) external view returns (address);
}

interface IRewardToken {
    function mint(address to, uint256 amount) external;
}

contract StakeOnReceive {
    IERC721 public immutable collection;
    IRewardToken public immutable reward;

    mapping(uint256 => address) public stakerOf;
    mapping(address => uint256) public stakedCount;

    constructor(IERC721 collection_, IRewardToken reward_) {
        collection = collection_;
        reward = reward_;
    }

    // VULNERABLE SURFACE: no check that msg.sender is the collection, state is written
    // and an external call is made from inside the hook.
    function onERC721Received(address, address from, uint256 tokenId, bytes calldata) external returns (bytes4) {
        stakerOf[tokenId] = from;
        stakedCount[from] += 1;
        reward.mint(from, 1 ether);
        return this.onERC721Received.selector;
    }

    // Checks-effects-interactions respected here on purpose: the hook above must be the
    // only callback-reentrancy surface in this file, so the guard tests exactly one thing.
    function unstake(uint256 tokenId) external {
        require(stakerOf[tokenId] == msg.sender, "not staker");
        delete stakerOf[tokenId];
        stakedCount[msg.sender] -= 1;
        collection.safeTransferFrom(address(this), msg.sender, tokenId);
    }
}
