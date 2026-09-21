// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Every function below writes STORAGE without bound. Each one also has a `memory` line or
/// a memory-array access that the StorageDoSAttacks exclusion used to mistake for evidence
/// that the write target is a memory local.
contract Registry {
    struct Proposal {
        address author;
        uint256 votes;
    }

    struct Info {
        uint256 amount;
        uint256 updated;
    }

    mapping(uint256 => Proposal) public proposals;
    mapping(address => Info) public infos;
    mapping(uint256 => uint256) public balances;
    address[] public players;
    uint256 public proposalCount;

    /// A storage-to-memory COPY mentions `proposals` on a `memory` line; it does not
    /// declare `proposals` as a memory local.
    function clone(uint256 id) external {
        Proposal memory p = proposals[id];
        proposals[++proposalCount] = p;
    }

    /// Same, inside a loop.
    function refresh(address[] calldata users) external {
        for (uint256 i = 0; i < users.length; i++) {
            Info memory x = infos[users[i]];
            infos[users[i]] = Info(x.amount + 1, block.timestamp);
        }
    }

    /// `seen[ids[i]] == 0` is a comparison on a memory array, not the write the rule
    /// matched -- that is `balances[ids[i]] = 1`, a storage mapping.
    function mark(uint256[] calldata ids) external {
        uint256[] memory seen = new uint256[](ids.length);
        for (uint256 i = 0; i < ids.length; i++) {
            if (seen[ids[i]] == 0) revert();
            balances[ids[i]] = 1;
        }
    }

    /// The push is the finding; a later memory scratch write says nothing about it.
    function join(uint256[] calldata ids) external {
        players.push(msg.sender);
        uint256[] memory tmp = new uint256[](ids.length);
        tmp[ids[0]] = 1;
    }

    /// The loop rule matched `balances[ids[i]] = v`. A memory `tmp[++k] = x;` ahead of it
    /// is the OTHER rule's shape and must not stand in for the write this rule found.
    function stash(uint256[] calldata ids) external {
        uint256[] memory tmp = new uint256[](ids.length + 1);
        uint256 k = 0;
        for (uint256 i = 0; i < ids.length; i++) {
            tmp[++k] = ids[i];
            balances[ids[i]] = k;
        }
    }
}
