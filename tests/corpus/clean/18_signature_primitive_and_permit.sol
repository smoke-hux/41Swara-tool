// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE — a hardened `ecrecover` primitive and a replay-protected signed action.
// Patterns under test:
//  * `Signatures.recover` is a PURE primitive. It rejects the malleable upper half of the
//    curve order (`s > secp256k1n/2`) and the zero address, so it is not malleable; and
//    being `pure` it cannot read a nonce or `block.chainid`, so replay protection cannot
//    live there — it belongs to the state-changing caller.
//  * `SignedAllowance.permit` is that caller: the digest binds chain id, contract,
//    nonce and deadline, and the nonce is consumed by `_useNonce` in the same path.
// Every finding reported on this file is a suspected false positive.
pragma solidity 0.8.24;

library Signatures {
    error InvalidSignature();

    function recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        // EIP-2: only the lower half of the curve order is accepted.
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            revert InvalidSignature();
        }
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }
}

contract SignedAllowance {
    bytes32 private constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    mapping(address => uint256) private _nonces;
    mapping(address => mapping(address => uint256)) public allowance;

    event Approval(address indexed owner, address indexed spender, uint256 value);

    error Expired(uint256 deadline);
    error WrongSigner(address recovered, address owner);

    function nonces(address owner) external view returns (uint256) {
        return _nonces[owner];
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        if (block.timestamp > deadline) revert Expired(deadline);

        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, _useNonce(owner), deadline));
        bytes32 digest = keccak256(abi.encodePacked(bytes2(0x1901), _domainSeparator(), structHash));

        address recovered = Signatures.recover(digest, v, r, s);
        if (recovered != owner) revert WrongSigner(recovered, owner);

        allowance[owner][spender] = value;
        emit Approval(owner, spender, value);
    }

    function _useNonce(address owner) private returns (uint256 current) {
        current = _nonces[owner];
        _nonces[owner] = current + 1;
    }

    function _domainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("SignedAllowance"), keccak256("1"), block.chainid, address(this))
        );
    }
}
