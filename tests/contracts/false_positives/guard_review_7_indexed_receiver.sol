// SPDX-License-Identifier: MIT
// REVIEW GUARD 7: an allowance spend through an INDEXED receiver -- `tokens[i]`,
// `pools[id].token` -- is still an external `transferFrom` from a caller-chosen source.
pragma solidity 0.8.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract MultiPuller {
    IERC20[] public tokens;
    struct Pool {
        IERC20 token;
    }
    mapping(uint256 => Pool) public pools;

    // VULNERABLE: pulls from any `from` that ever approved this contract.
    function pullIndexed(uint256 i, address from, uint256 amount) external {
        tokens[i].transferFrom(from, address(this), amount);
    }

    // VULNERABLE: same through a struct member.
    function pullPool(uint256 id, address from, uint256 amount) external {
        pools[id].token.transferFrom(from, address(this), amount);
    }

    // SAFE: bound to the caller.
    function pullMine(uint256 i, address from, uint256 amount) external {
        require(from == msg.sender, "not yours");
        tokens[i].transferFrom(from, address(this), amount);
    }
}
