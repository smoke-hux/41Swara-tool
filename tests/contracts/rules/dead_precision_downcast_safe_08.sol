// SPDX-License-Identifier: MIT
// FALSE-POSITIVE TWIN for the same defect. Recategorising the two rules must NOT widen
// the ArithmeticIssues overflow suppression, and must NOT bypass the UnsafeDowncast
// category's own filters:
//   * the downcast is guarded by SafeCast, which UnsafeDowncast suppresses on;
//   * the plain additions are real overflow claims and stay suppressed on 0.8+.
pragma solidity 0.8.24;

library SafeCast {
    function toUint64(uint256 value) internal pure returns (uint64) {
        require(value <= type(uint64).max, "overflow");
        return uint64(value);
    }
}

contract CheckedVault {
    using SafeCast for uint256;

    uint64 public packedAmount;
    uint256 public total;

    function pack(uint256 amount) external {
        packedAmount = uint64(uint256(amount));
    }

    function add(uint256 a, uint256 b) external {
        total = a + b;
        total = total + a * b;
    }
}
