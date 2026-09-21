// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Both `unchecked` blocks contain a genuine multiplication overflow next to something
/// the operand-validation shortcuts would excuse on its own.
contract Vault {
    mapping(address => uint256) public shares;
    uint256 public constant FEE = 10;
    uint256 public total;
    uint256 public count;
    uint256 public fees;

    /// `amount` is shared with an earlier checked addition, but `amount + FEE` is not an
    /// accumulator that bounds `amount * multiplier`.
    function deposit(uint256 amount, uint256 multiplier) external {
        uint256 fee = amount + FEE;
        fees = fee;
        unchecked {
            shares[msg.sender] += amount * multiplier;
        }
    }

    /// The `+= 1` is harmless; the plain assignment beside it is not.
    function buy(uint256 price, uint256 qty) external {
        unchecked {
            total = price * qty;
            count += 1;
        }
    }
}
