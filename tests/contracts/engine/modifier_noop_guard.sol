pragma solidity ^0.8.20;

// A vendored no-op guard authorizes nobody, however familiar its name.
contract Ownable {
    modifier onlyOwner() { _; }
}

contract Vault is Ownable {
    address public admin;

    function setAdmin(address a) external onlyOwner {
        admin = a;
    }
}
