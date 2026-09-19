// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/utils/Nonces.sol";
contract Signed is Nonces {
    mapping(address => uint256) public balances;
    bytes32 public immutable DOMAIN_SEPARATOR = keccak256(abi.encode(block.chainid, address(this)));
    function claimWithSig(address signer, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        uint256 nonce = _useNonce(signer);
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, keccak256(abi.encode(signer, amount, nonce))));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer && recovered != address(0), "bad sig");
        balances[signer] += amount;
    }
}
