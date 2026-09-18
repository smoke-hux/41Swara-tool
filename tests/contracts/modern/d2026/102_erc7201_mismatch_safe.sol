// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract NamespacedModulesSafe {
    /// @custom:storage-location erc7201:example.main
    struct MainStorage {
        uint256 x;
        address owner;
    }

    bytes32 private constant MAIN_STORAGE_LOCATION =
        0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500;

    /// @custom:storage-location erc7201:openzeppelin.storage.Initializable
    struct InitializableStorage {
        uint64 initialized;
        bool initializing;
    }

    bytes32 private constant INITIALIZABLE_STORAGE =
        0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    /// The slot for this namespace is derived in another file. The bytes32 constants
    /// that follow are a role id and a typehash and must not be paired with it.
    /// @custom:storage-location erc7201:example.remote
    struct RemoteStorage {
        uint256 y;
    }

    bytes32 public constant ADMIN_ROLE = 0xa49807205ce4d355092ef5a8a18f56e8913cf4a201fbe287825b095693c21775;
    bytes32 private constant PERMIT_TYPEHASH = 0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9;

    function _main() private pure returns (MainStorage storage $) {
        assembly {
            $.slot := MAIN_STORAGE_LOCATION
        }
    }

    function slotOf(string memory id) external pure returns (bytes32) {
        return keccak256(abi.encode(uint256(keccak256(bytes(id))) - 1)) & ~bytes32(uint256(0xff));
    }

    function setX(uint256 v) external {
        require(msg.sender == _main().owner, "not owner");
        _main().x = v;
    }
}
