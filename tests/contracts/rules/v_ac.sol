// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract AC {
    address owner;
    uint256 fee;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function setFee(uint256 f) external onlyOwner { fee = f; }
    function withdraw() external onlyOwner { payable(owner).transfer(address(this).balance); }
    function set(uint256 f) external { fee = f; }
}
