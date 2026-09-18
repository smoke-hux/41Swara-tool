// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE
// Pattern under test: LayerZero v2 composer validating msg.sender == endpoint and _from == oft.
// Every finding reported on this file is a suspected FALSE POSITIVE.
pragma solidity 0.8.30;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ComposerSafe {
    IERC20 public immutable token;
    address public immutable endpoint;
    address public immutable oft;

    constructor(IERC20 t, address e, address o) {
        require(address(t) != address(0) && e != address(0) && o != address(0), "zero address");
        token = t;
        endpoint = e;
        oft = o;
    }

    function lzCompose(
        address _from,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) external payable {
        require(msg.sender == endpoint, "not endpoint");
        require(_from == oft, "untrusted OApp");
        (address to, uint256 amount) = abi.decode(_message, (address, uint256));
        require(token.transfer(to, amount), "transfer failed");
    }
}
