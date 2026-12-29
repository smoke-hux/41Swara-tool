pragma solidity ^0.8.20;

// Item 4: a modifier that validates an ARGUMENT is not access control. `validAddr(o)`
// must not hide the missing authorization on `setOwner`.
contract Fees {
    address public owner;
    uint256 public fee;

    modifier validAddr(address a) { require(a != address(0)); _; }

    function setOwner(address o) external validAddr(o) { owner = o; }
}
