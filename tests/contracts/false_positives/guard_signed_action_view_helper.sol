// SPDX-License-Identifier: MIT
// OVER-SUPPRESSION GUARD for replay findings on signature-recovery primitives.
//
// Replay findings are no longer reported ON a pure/view recovery helper (it cannot hold
// a nonce). The obligation moves to the state-changing function that acts on the
// recovered signer -- so that function MUST be reported when it consumes nothing.
pragma solidity 0.8.24;

contract VoucherPayout {
    address public immutable issuer;

    constructor(address issuer_) payable {
        issuer = issuer_;
    }

    // Read-only verifier: recovers and compares, records nothing.
    function _isIssuerSignature(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal view returns (bool) {
        address signer = ecrecover(digest, v, r, s);
        return signer != address(0) && signer == issuer;
    }

    // VULNERABLE: the same voucher can be redeemed again and again -- no nonce, no
    // used-digest map, nothing consumed on this path.
    function redeem(address payable to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(address(this), block.chainid, to, amount));
        require(_isIssuerSignature(digest, v, r, s), "bad signature");
        to.transfer(amount);
    }
}

contract VoucherPayoutFixed {
    address public immutable issuer;
    mapping(bytes32 => bool) public usedDigests;

    constructor(address issuer_) payable {
        issuer = issuer_;
    }

    function _isIssuerSignature(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal view returns (bool) {
        address signer = ecrecover(digest, v, r, s);
        return signer != address(0) && signer == issuer;
    }

    // SAFE counterpart: the digest is marked used before the payout.
    function redeemOnce(address payable to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(address(this), block.chainid, to, amount));
        require(!usedDigests[digest], "already redeemed");
        require(_isIssuerSignature(digest, v, r, s), "bad signature");
        usedDigests[digest] = true;
        to.transfer(amount);
    }
}
