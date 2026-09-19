// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 32: an oracle price setter with NO access control,
// as opposed to one gated by `onlyRole(ORACLE_ADMIN_ROLE)`.
pragma solidity 0.8.24;

contract OpenOracle {
    uint256 public price;

    function setPrice(uint256 newPrice) external {
        price = newPrice;
    }
}
