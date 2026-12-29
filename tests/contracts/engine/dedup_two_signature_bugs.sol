pragma solidity ^0.8.20;

// Two DIFFERENT signature bugs in one function: the `ecrecover` result is never checked
// AND the signed action has no nonce. One fix does not address the other.
contract Claim {
    mapping(address => uint256) public paid;

    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s, uint256 amount) external {
        address signer = ecrecover(h, v, r, s);
        paid[signer] += amount;
    }
}
