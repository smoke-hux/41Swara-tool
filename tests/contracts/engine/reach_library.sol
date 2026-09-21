pragma solidity ^0.8.20;

// A library has no public functions of its own, so a call-graph walk finds no entry
// point and every finding inside it used to be deleted.
library Exec {
    function run(address target, bytes memory data) internal returns (bool) {
        (bool ok,) = target.delegatecall(data);
        return ok;
    }
}
