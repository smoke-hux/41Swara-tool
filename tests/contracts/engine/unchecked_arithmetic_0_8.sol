pragma solidity ^0.8.20;

// Item 13: the "Unchecked Arithmetic in 0.8.0+" rule only ever fires on 0.8 code, which is
// exactly when both filter layers used to drop every ArithmeticIssues finding -- so the rule
// was dead. An explicit `unchecked` block is where the compiler emits NO overflow check.
contract Accumulator {
    uint256 public total;

    function add(uint256 amount) external {
        unchecked { total = total + amount; }
    }
}
