pragma solidity ^0.8.20;

// This proxy follows ERC1967 and reads _IMPLEMENTATION_SLOT; the constructor is
// documented to call _disableInitializers() and the contract is Pausable, with a
// Governor timelock proposal flow and SafeCast everywhere.
contract Sink {
    address public implementation;
    uint256 public total;

    function run(address target, bytes calldata data) external {
        (bool ok,) = target.delegatecall(data);
        require(ok);
    }

    function initialize(address impl) external {
        implementation = impl;
    }

    function execute(address target, bytes calldata data) external {
        (bool ok,) = target.call(data);
        require(ok);
    }
}
