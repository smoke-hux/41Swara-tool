// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for "[EIP-2612] Permit Signature Replay Attack". The old pattern had no
// `(?s)`, so `function permit ( .. ecrecover` needed both tokens on ONE physical line --
// impossible for a conventional seven-parameter permit -- and the finding was then
// suppressed outright by a blanket "any title containing Replay + block.chainid" rule.
//
// This permit reads nonces[owner] into the digest but never ADVANCES it, so one signature
// re-grants the allowance forever.
pragma solidity 0.8.24;

contract ReplayablePermit {
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    bytes32 private constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    constructor() {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
                keccak256("Tok"),
                block.chainid,
                address(this)
            )
        );
    }

    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(deadline >= block.timestamp, "expired");
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                DOMAIN_SEPARATOR,
                keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonces[owner], deadline))
            )
        );
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == owner, "bad sig");
        allowance[owner][spender] = value;
    }
}
