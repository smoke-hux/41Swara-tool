// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Two namespaced modules; the second kept a constant that is not its slot.
contract NamespacedModulesVuln {
    /// @custom:storage-location erc7201:example.main
    struct MainStorage {
        uint256 x;
        address owner;
    }

    // keccak256(abi.encode(uint256(keccak256("example.main")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant MAIN_STORAGE_LOCATION =
        0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500;

    /// @custom:storage-location erc7201:example.fees
    struct FeeStorage {
        uint256 feeBps;
        address collector;
    }

    // VULNERABLE: this is NOT the slot of "example.fees".
    bytes32 private constant FEE_STORAGE_LOCATION =
        0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab501;

    function _main() private pure returns (MainStorage storage $) {
        assembly {
            $.slot := MAIN_STORAGE_LOCATION
        }
    }

    function _fees() private pure returns (FeeStorage storage $) {
        assembly {
            $.slot := FEE_STORAGE_LOCATION
        }
    }

    function setFee(uint256 bps) external {
        require(msg.sender == _main().owner, "not owner");
        _fees().feeBps = bps;
    }
}

/// Formula written out with the mask forgotten.
contract NamespacedFormulaVuln {
    function slotOf(string memory id) external pure returns (bytes32) {
        return keccak256(abi.encode(uint256(keccak256(bytes(id))) - 1));
    }
}
