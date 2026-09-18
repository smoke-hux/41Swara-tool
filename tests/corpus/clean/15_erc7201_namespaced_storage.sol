// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE — ERC-7201 namespaced storage in an upgradeable contract.
// Pattern under test: state kept in a struct at a hashed slot (the OpenZeppelin v5
// upgradeable layout) instead of sequential slots plus a `__gap`. Sequential-slot
// collisions between versions or base contracts cannot occur, so neither
// "Storage Collision in Upgradeable Contracts" nor "Missing Storage Gap" applies.
// Every finding reported on this file is a suspected false positive.
pragma solidity 0.8.24;

abstract contract Initializable {
    /// @custom:storage-location erc7201:corpus.storage.Initializable
    struct InitializableStorage {
        bool initialized;
    }

    // keccak256(abi.encode(uint256(keccak256("corpus.storage.Initializable")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant INITIALIZABLE_STORAGE =
        0x15e7a6f9f049d481a434178336e567c5f3c0d03d0084cb31027f2b25e04cb900;

    error AlreadyInitialized();

    modifier initializer() {
        InitializableStorage storage $ = _getInitializableStorage();
        if ($.initialized) revert AlreadyInitialized();
        $.initialized = true;
        _;
    }

    function _getInitializableStorage() private pure returns (InitializableStorage storage $) {
        assembly {
            $.slot := INITIALIZABLE_STORAGE
        }
    }
}

contract NamespacedVault is Initializable {
    /// @custom:storage-location erc7201:corpus.storage.NamespacedVault
    struct VaultStorage {
        address owner;
        uint256 cap;
        mapping(address => uint256) credits;
    }

    // keccak256(abi.encode(uint256(keccak256("corpus.storage.NamespacedVault")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant VAULT_STORAGE =
        0xd149c9c2ce740d229d0f963d0fb8b2b3ae0031f7b959074948cfd198c0549900;

    event CapChanged(uint256 previousCap, uint256 newCap);

    error NotOwner(address caller);
    error ZeroOwner();

    modifier onlyOwner() {
        if (msg.sender != _getVaultStorage().owner) revert NotOwner(msg.sender);
        _;
    }

    function initialize(address owner_, uint256 cap_) external initializer {
        if (owner_ == address(0)) revert ZeroOwner();
        VaultStorage storage $ = _getVaultStorage();
        $.owner = owner_;
        $.cap = cap_;
    }

    function setCap(uint256 newCap) external onlyOwner {
        VaultStorage storage $ = _getVaultStorage();
        emit CapChanged($.cap, newCap);
        $.cap = newCap;
    }

    function cap() external view returns (uint256) {
        return _getVaultStorage().cap;
    }

    function _getVaultStorage() private pure returns (VaultStorage storage $) {
        assembly {
            $.slot := VAULT_STORAGE
        }
    }
}
