// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 39: the contract IMPLEMENTS onERC721Received, and the
// hook writes state and calls out. That is a real re-entry surface, unlike a receiver that
// only returns the selector (tests/corpus/clean/17_nft_receiver_hooks.sol) or a CALL to the
// hook in OpenZeppelin's `try … catch` shape (eip_t10_erc721_oz_check.sol).
pragma solidity 0.8.24;

interface IRewardToken {
    function mint(address to, uint256 amount) external;
}

contract NftStaker {
    IRewardToken public reward;

    mapping(uint256 => address) public stakerOf;
    mapping(address => uint256) public stakedCount;

    function onERC721Received(address, address from, uint256 tokenId, bytes calldata)
        external
        returns (bytes4)
    {
        stakerOf[tokenId] = from;
        stakedCount[from] += 1;
        reward.mint(from, 1 ether);
        return this.onERC721Received.selector;
    }
}
