// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract S {
    address owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function kill() external onlyOwner {
        selfdestruct(payable(owner));
    }
    function chk() external view returns (bool) {
        if (address(this).balance == 0) { return true; }
        return false;
    }
    function rnd() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.number, msg.sender))) % 10;
    }
    function h(bytes memory a, bytes memory b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
    function dl(address impl, bytes memory d) external onlyOwner {
        (bool ok, ) = impl.delegatecall(abi.encodeWithSelector(bytes4(0), d));
        require(ok);
    }
}
