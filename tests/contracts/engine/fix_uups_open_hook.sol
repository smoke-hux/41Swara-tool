pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

// The canonical UUPS bug: an EMPTY `_authorizeUpgrade`. However many `onlyOwner`s the
// rest of the file carries, the upgrade path is open and must still be reported.
contract OpenUpgrade is UUPSUpgradeable, OwnableUpgradeable {
    address public implementation;

    function setImplementationAddress(address a) external onlyOwner {
        implementation = a;
    }

    function upgradeImplementation(address newImplementation) external {
        _authorizeUpgrade(newImplementation);
        implementation = newImplementation;
    }

    function _authorizeUpgrade(address newImplementation) internal override {}
}
