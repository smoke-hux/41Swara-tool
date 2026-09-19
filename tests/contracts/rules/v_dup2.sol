// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
interface IERC777Recipient { function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata) external; }
contract D2 {
    uint256 public n;
    function ping(address a) external {
        a.call("");
    }
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata) external {
        n += 1;
    }
    function inc(uint256 a, uint256 b) external {
        unchecked { n = a + b; }
    }
    function mint1155(address to, uint256 id) external {
        _mint(to, id, 1, ""); // ERC1155
    }
    function _mint(address, uint256, uint256, bytes memory) internal {}
}
