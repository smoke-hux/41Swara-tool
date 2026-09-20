// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for the "invisible on 0.8+" rule-category defect.
// `Precision Loss in Division` and `Unsafe Type Downcast` were both filed under
// ArithmeticIssues, whose context filter drops every title that is not
// "Unchecked Arithmetic"/"Fee-on-Transfer" once the compiler checks overflow. Neither is
// an overflow claim -- truncation is not overflow -- so both were silent on 0.8+.
pragma solidity 0.8.24;

contract TruncatingVault {
    mapping(address => uint256) public balances;
    uint64 public packedAmount;

    // Divide-then-multiply: the remainder is lost before the multiplication.
    function feeOf(uint256 amount) external pure returns (uint256) {
        uint256 fee = amount / 100 * 3;
        return fee;
    }

    // Explicit downcast: silently truncates above 2**64-1 on every compiler version.
    function pack(uint256 amount) external {
        packedAmount = uint64(uint256(amount));
    }
}
