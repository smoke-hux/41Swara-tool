// SPDX-License-Identifier: MIT
// COVERAGE FIXTURE — "Precision Loss in Division" (PrecisionLoss) and "Unsafe
// Type Downcast" (UnsafeDowncast). Both are registered for every version, but
// until a recent recategorisation they were filed under ArithmeticIssues and so
// were invisible on 0.8+; this is the pre-0.8 half of their coverage. The
// `.transfer()` gas rule is still in scope at 0.6, and `suicide()` is NOT --
// the 0.6 rule set carries `selfdestruct` instead.
pragma solidity 0.6.12;

contract TruncatingVault {
    address payable public treasury;
    uint64 public cachedPrice;

    constructor(address payable _treasury) public {
        treasury = _treasury;
    }

    // Precision Loss in Division
    function feeOn(uint256 amount) public pure returns (uint256) {
        return amount / 100 * 3;
    }

    // Unsafe Type Downcast
    function cachePrice(int256 answer) public {
        require(msg.sender == treasury, "not treasury");
        cachedPrice = uint64(uint256(answer));
    }

    // transfer() Gas Limitation
    function collect(uint256 amount) public {
        require(msg.sender == treasury, "not treasury");
        treasury.transfer(amount);
    }

    // The 0.4/0.5-only `suicide` rule must NOT be registered here.
    function retire() public {
        require(msg.sender == treasury, "not treasury");
        suicide(treasury);
    }
}
