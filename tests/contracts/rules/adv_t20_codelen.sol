// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Caller {
    error AddressEmptyCode(address target);
    function callIt(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(0xBEEF));
        if (target.code.length == 0) revert AddressEmptyCode(target);
        (bool ok, bytes memory ret) = target.call(data);
        require(ok);
        return ret;
    }
}
