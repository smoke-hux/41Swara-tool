// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
contract P is Ownable, Pausable {
    constructor() Ownable(msg.sender) {}
    function emergencyPause() external onlyOwner {
        _pause();
    }
}
