// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 29: the actual MinimalForwarder contract (KiloEx),
// as opposed to an ERC2771Context consumer that merely mentions `isTrustedForwarder`.
pragma solidity 0.8.24;

contract MinimalForwarder {
    struct ForwardRequest {
        address from;
        address to;
        uint256 value;
        uint256 gas;
        uint256 nonce;
        bytes data;
    }

    mapping(address => uint256) private _nonces;

    function execute(ForwardRequest calldata req, bytes calldata signature)
        external
        payable
        returns (bool, bytes memory)
    {
        _nonces[req.from] = req.nonce + 1;
        signature;
        return req.to.call{gas: req.gas, value: req.value}(req.data);
    }
}
