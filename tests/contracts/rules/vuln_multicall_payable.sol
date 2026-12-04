// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 36: a PAYABLE multicall that delegatecalls without
// tracking consumed value -- every sub-call sees the full msg.value. The non-payable
// variant (adv_t18_multicall.sol) is the safe case the rule used to flag instead.
pragma solidity 0.8.24;

contract PayableBatcher {
    mapping(address => uint256) public credited;

    function credit() external payable {
        credited[msg.sender] += msg.value;
    }

    function multicall(bytes[] calldata data) external payable returns (bytes[] memory results) {
        results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory res) = address(this).delegatecall(data[i]);
            require(ok, "fail");
            results[i] = res;
        }
    }
}
