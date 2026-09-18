// SPDX-License-Identifier: MIT
// EXPECT: P256PrecompileUncheckedResult
// VULN CORPUS CASE - P-256 precompile (EIP-7951 / RIP-7212) result accepted on `success` alone.
pragma solidity 0.8.30;

/// Passkey wallet that trusts `success` from the P-256 precompile.
contract PasskeyWalletVuln {
    address internal constant P256_VERIFIER = address(0x100);

    bytes32 public immutable qx;
    bytes32 public immutable qy;
    uint256 public nonce;

    constructor(bytes32 x, bytes32 y) {
        qx = x;
        qy = y;
    }

    // VULNERABLE: returned bytes discarded. Invalid signature => empty return,
    // success == true.
    function _verify(bytes32 digest, bytes32 r, bytes32 s) internal view returns (bool) {
        (bool ok, ) = P256_VERIFIER.staticcall(abi.encode(digest, r, s, qx, qy));
        return ok;
    }

    // VULNERABLE (Yul): only the call status is used.
    function _verifyAsm(bytes32 digest, bytes32 r, bytes32 s) internal view returns (bool ok) {
        bytes memory input = abi.encode(digest, r, s, qx, qy);
        assembly {
            ok := staticcall(gas(), 0x100, add(input, 0x20), 0xa0, 0x00, 0x20)
        }
    }

    function execute(address to, bytes calldata data, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(to, data, nonce++));
        require(_verify(digest, r, s) || _verifyAsm(digest, r, s), "bad sig");
        (bool sent, ) = to.call(data);
        require(sent, "call failed");
    }
}
