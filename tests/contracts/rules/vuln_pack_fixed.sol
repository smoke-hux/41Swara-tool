// SPDX-License-Identifier: MIT
// FALSE-POSITIVE FIXTURE for issue #10 item 43: every operand is FIXED size, so the packed
// encoding is unambiguous and no collision exists. This is the canonical EIP-712 digest.
pragma solidity 0.8.24;

contract Eip712Digest {
    bytes32 private immutable _domainSeparator;

    constructor(bytes32 domainSeparator_) {
        _domainSeparator = domainSeparator_;
    }

    function hashTypedData(bytes32 structHash) external view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes2(0x1901), _domainSeparator, structHash));
    }

    function pairKey(address a, uint256 id) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, id));
    }
}
