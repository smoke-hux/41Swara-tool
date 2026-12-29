// SPDX-License-Identifier: MIT
// Unguarded initializers the name- and line-bound checks missed or excused, followed by
// guarded shapes that must stay silent.
pragma solidity ^0.8.20;

abstract contract Initializable {
    modifier initializer() { _; }
    modifier reinitializer(uint64 v) { _; }
    modifier onlyInitializing() { _; }
    function _disableInitializers() internal {}
}

contract Vault is Initializable {
    address public owner;
    address public guardian;

    constructor() {
        // Locks the IMPLEMENTATION only; the proxy's initializers stay callable.
        _disableInitializers();
    }

    function init(address owner_) external {
        owner = owner_;
    }

    function initialize(
        address owner_,
        address guardian_
    ) external {
        owner = owner_;
        guardian = guardian_;
    }

    function initializeV2(address o) external /* initializer */ {
        owner = o;
    }

    function initializeV3(address initializerKeeper) external {
        guardian = initializerKeeper;
    }

    function __Vault_init(address o) public {
        owner = o;
    }

    // --- guarded: must stay silent ---

    function initializeV4(address o) external reinitializer(4) {
        owner = o;
    }

    function initializeV5(
        address o
    ) external reinitializer(5) {
        owner = o;
    }

    function __Vault_init_unchained(address o) internal onlyInitializing {
        owner = o;
    }
}
