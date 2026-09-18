// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE
// Pattern under test: P-256 precompile result length- and value-checked (Solidity and Yul).
// Every finding reported on this file is a suspected FALSE POSITIVE.
pragma solidity 0.8.30;

/// Same wallet, result validated the way OpenZeppelin P256 does it.
contract PasskeyWalletSafe {
    address internal constant P256_VERIFIER = address(0x100);

    bytes32 public immutable qx;
    bytes32 public immutable qy;
    uint256 public nonce;

    constructor(bytes32 x, bytes32 y) {
        qx = x;
        qy = y;
    }

    function _verify(bytes32 digest, bytes32 r, bytes32 s) internal view returns (bool) {
        (bool ok, bytes memory ret) = P256_VERIFIER.staticcall(abi.encode(digest, r, s, qx, qy));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _verifyAsm(bytes32 digest, bytes32 r, bytes32 s) internal view returns (bool valid) {
        bytes memory input = abi.encode(digest, r, s, qx, qy);
        assembly {
            mstore(0x00, 0)
            let ok := staticcall(gas(), 0x100, add(input, 0x20), 0xa0, 0x00, 0x20)
            valid := and(ok, and(eq(returndatasize(), 0x20), eq(mload(0x00), 1)))
        }
    }

    // 0x100 here is a MEMORY offset of a modexp (0x05) call, not a call target.
    function _modexp(bytes memory input) internal view returns (bool ok) {
        assembly {
            ok := staticcall(gas(), 0x05, add(input, 0x20), 0x100, 0x100, 0x20)
        }
    }

    // Signature check only (ERC-1271 style); no arbitrary call, so the file stays
    // focused on the precompile pattern.
    function isValidP256(bytes32 digest, bytes32 r, bytes32 s) external view returns (bool) {
        return _verify(digest, r, s) && _verifyAsm(digest, r, s) && _modexp(abi.encode(digest));
    }
}
