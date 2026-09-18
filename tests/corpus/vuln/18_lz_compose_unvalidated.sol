// SPDX-License-Identifier: MIT
// EXPECT: LayerZeroComposeUnvalidated
// VULN CORPUS CASE - LayerZero v2 composer without endpoint / originating-OApp validation.
pragma solidity 0.8.30;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Composer with no checks at all.
contract ComposerOpenVuln {
    IERC20 public immutable token;

    constructor(IERC20 t) {
        token = t;
    }

    // VULNERABLE: anyone can call this with a forged message.
    function lzCompose(
        address _from,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) external payable {
        (address to, uint256 amount) = abi.decode(_message, (address, uint256));
        token.transfer(to, amount);
    }
}

/// Composer that checks the endpoint but not the originating OApp.
contract ComposerNoFromVuln {
    IERC20 public immutable token;
    address public immutable endpoint;

    constructor(IERC20 t, address e) {
        token = t;
        endpoint = e;
    }

    // VULNERABLE: any OApp can sendCompose() to this contract via the real endpoint.
    function lzCompose(
        address _from,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) external payable {
        require(msg.sender == endpoint, "not endpoint");
        (address to, uint256 amount) = abi.decode(_message, (address, uint256));
        token.transfer(to, amount);
    }
}
