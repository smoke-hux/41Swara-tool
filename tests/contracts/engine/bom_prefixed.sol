pragma solidity ^0.8.20;
contract Bommed {
    address public owner;
    function setOwner(address o) external { owner = o; }
}
