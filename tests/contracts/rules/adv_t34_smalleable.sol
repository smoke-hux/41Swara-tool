// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Sig {
    mapping(address => uint256) public nonces;
    bytes32 public immutable DOMAIN_SEPARATOR = keccak256(abi.encode(block.chainid, address(this)));
    function recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        require(uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0, "malleable");
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "bad");
        return signer;
    }
}
