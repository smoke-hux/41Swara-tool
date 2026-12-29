// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

// A base with a child: growing BaseV1 shifts Child's `limit`.
contract BaseV1 is Initializable {
    address public admin;

    function initialize(address _admin) public initializer {
        admin = _admin;
    }
}

contract Child is BaseV1 {
    uint256 public limit;
}
