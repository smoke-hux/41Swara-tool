// SPDX-License-Identifier: MIT
// FALSE-POSITIVE TWIN: three CORRECT ERC-2612 shapes that must stay silent.
//   * `NoncePermit`  -- post-increments nonces[owner] inside the digest;
//   * `UseNonce`     -- OpenZeppelin's `_useNonce(owner)`;
//   * `IERC2612`     -- a bodyless interface declaration, which claims nothing.
pragma solidity 0.8.24;

interface IERC2612 {
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;

    function nonces(address owner) external view returns (uint256);
}

contract NoncePermit {
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    constructor() {
        DOMAIN_SEPARATOR = keccak256(abi.encode(block.chainid, address(this)));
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
                keccak256(abi.encode(owner, spender, value, nonces[owner]++, deadline))
            )
        );
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == owner, "bad sig");
        allowance[owner][spender] = value;
    }
}

abstract contract UseNonce {
    mapping(address => uint256) private _nonces;

    function _hashTypedDataV4(bytes32 structHash) internal view virtual returns (bytes32);

    function _approve(address owner, address spender, uint256 value) internal virtual;

    function _useNonce(address owner) internal returns (uint256 current) {
        current = _nonces[owner];
        _nonces[owner] += 1;
    }

    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public virtual {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(owner, spender, value, _useNonce(owner), deadline))
        );
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "invalid signature");
        _approve(owner, spender, value);
    }
}
