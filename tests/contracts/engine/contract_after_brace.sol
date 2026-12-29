pragma solidity ^0.8.20;
contract A { uint256 public a; }
} contract B is A {
    address public admin;
    function setAdmin(address x) external { admin = x; }
}
