pragma solidity ^0.8.20;

contract C {
    address public target;

    function f() external {
        (bool ok,) = target.call("");
        uint256 unusedLocal = 1;
        ok = false;
        require(!ok || unusedLocal == 1);
    }
}
