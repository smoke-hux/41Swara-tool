// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 43: two adjacent DYNAMIC arguments, so the packed bytes
// of ("a","bc") and ("ab","c") are identical and one signature authorises both.
pragma solidity 0.8.24;

contract SignedActions {
    address public signer;

    function hashRequest(string memory action, string memory target, uint256 amount)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(action, target, amount));
    }
}
