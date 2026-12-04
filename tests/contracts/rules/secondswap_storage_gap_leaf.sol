// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

// SecondSwap VestingDeployer: a concrete implementation nothing inherits. Its next version
// appends after its own last variable; there is no child for a gap to protect.
contract VestingDeployer is Initializable {
    address public s2Admin;
    address public manager;

    function initialize(address _admin) public initializer {
        s2Admin = _admin;
    }
}
