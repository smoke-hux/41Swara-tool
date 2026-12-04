// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract RegistryShapes {
    address public owner;
    // Removable allowlist.
    mapping(address => bool) public allowedTarget;
    // One-shot by design: replay protection.
    mapping(bytes32 => bool) public usedDigest;
    // Per-user flag set by the user, not an admin registry.
    mapping(address => bool) public optedIn;
    // Blacklist: gated negatively, so a permanent entry is a ban, not a grant.
    mapping(address => bool) public banned;

    modifier onlyOwner() {
        require(msg.sender == owner, "owner");
        _;
    }

    function allow(address t) external onlyOwner { allowedTarget[t] = true; }
    function disallow(address t) external onlyOwner { allowedTarget[t] = false; }

    function consume(bytes32 d) external onlyOwner {
        require(!usedDigest[d], "used");
        usedDigest[d] = true;
    }

    function optIn() external { optedIn[msg.sender] = true; }

    function ban(address a) external onlyOwner { banned[a] = true; }

    function act(address t, bytes32 d) external view returns (bool) {
        require(allowedTarget[t], "target");
        require(optedIn[msg.sender], "opt in");
        require(!banned[msg.sender], "banned");
        if (usedDigest[d]) return false;
        return true;
    }
}
