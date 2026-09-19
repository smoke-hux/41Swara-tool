// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
abstract contract ERC2771Context {
    address private immutable _trustedForwarder;
    constructor(address trustedForwarder_) { _trustedForwarder = trustedForwarder_; }
    function trustedForwarder() public view virtual returns (address) { return _trustedForwarder; }
    function isTrustedForwarder(address forwarder) public view virtual returns (bool) { return forwarder == trustedForwarder(); }
}
