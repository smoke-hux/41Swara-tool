// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract P {
    address constant P256 = address(0x100);
    function verifyOk(bytes memory input) external view returns (bool) {
        (bool ok, bytes memory ret) = P256.staticcall(input);
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
    function verifyBad(bytes memory input) external view returns (bool) {
        (bool ok, ) = address(0x100).staticcall(input);
        return ok;
    }
    function verifyAsmBad(bytes32 h, uint256 r, uint256 s, uint256 x, uint256 y) external view returns (bool ok) {
        assembly {
            let m := mload(0x40)
            mstore(m, h) mstore(add(m,0x20), r) mstore(add(m,0x40), s) mstore(add(m,0x60), x) mstore(add(m,0x80), y)
            ok := staticcall(gas(), 0x100, m, 0xa0, 0, 0)
        }
    }
}
