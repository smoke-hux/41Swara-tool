// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract Composer {
    address public endpoint;
    event Composed(address from);
    function lzCompose(address _from, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "ep");
        emit Composed(_from);
        _handle(_message);
    }
    function _handle(bytes calldata) internal {}
}
