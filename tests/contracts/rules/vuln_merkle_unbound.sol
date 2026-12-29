// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 34: the leaf binds only an index and an amount, with
// no claimant address, so any observer can front-run the proof and take the payout.
pragma solidity 0.8.24;

library MerkleProof {
    function verify(bytes32[] calldata proof, bytes32 root, bytes32 leaf)
        internal
        pure
        returns (bool)
    {
        proof;
        return root == leaf;
    }
}

contract UnboundDistributor {
    bytes32 public merkleRoot;
    mapping(uint256 => bool) public claimed;

    function claim(uint256 index, uint256 amount, bytes32[] calldata merkleProof) external {
        require(!claimed[index], "claimed");
        bytes32 node = keccak256(abi.encode(index, amount));
        require(MerkleProof.verify(merkleProof, merkleRoot, node), "invalid proof");
        claimed[index] = true;
        payable(msg.sender).transfer(amount);
    }
}
