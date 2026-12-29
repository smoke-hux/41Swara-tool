pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

// `onlyOwner` comes from OwnableUpgradeable, whose body is not in this file. It is a
// genuine authorization modifier, so the UUPS hook IS guarded and the layer-1 proxy
// suppression must fire -- even with the layer-3 filter switched off.
contract GuardedUpgrade is UUPSUpgradeable, OwnableUpgradeable {
    address public implementation;

    function upgradeImplementation(address newImplementation) external {
        _authorizeUpgrade(newImplementation);
        implementation = newImplementation;
    }

    function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}
}
