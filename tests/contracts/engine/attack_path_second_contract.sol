pragma solidity ^0.8.20;

// The narrative must name the contract the finding is IN, not the first one in the file.
contract FirstInFile {
    uint256 public value;
    function harmless() external view returns (uint256) { return value; }
}

contract SecondInFile {
    address public admin;
    function setAdmin(address a) external { admin = a; }
}
