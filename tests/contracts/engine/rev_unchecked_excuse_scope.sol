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

    struct Order {
        uint256 price;
    }

    mapping(address => uint256) public a;
    mapping(address => uint256) public b;

    /// The rule's match stops at `count += 1`, because its regex does not recognise
    /// `order.price * qty`; the shortcut must still see the rest of the block.
    function fill(Order calldata order, uint256 qty) external {
        unchecked {
            count += 1;
            total = order.price * qty;
        }
    }

    /// The first block is excused by its own guard. Its add is itself UNCHECKED, though,
    /// so it bounds nothing for the second block, which only shares `amount` with that
    /// guard.
    function credit(address owner, uint256 amount) external {
        if (a[msg.sender] > type(uint256).max - amount) revert();
        unchecked {
            a[msg.sender] += amount;
        }
        fees = amount;
        unchecked {
            b[owner] += amount;
        }
    }

    /// A guard names both operands of the subtraction; it says nothing about
    /// `price * qty` in the same block.
    function settle(uint256 amt, uint256 price, uint256 qty) external {
        if (a[msg.sender] < amt) revert();
        unchecked {
            a[msg.sender] -= amt;
            total = price * qty;
        }
    }

    /// The part-to-whole excuse covers the SAME amount only: the guard proves the part
    /// holds `amt`, and says nothing about taking `extra` from the total.
    function burnMore(uint256 amt, uint256 extra) external {
        if (a[msg.sender] < amt) revert();
        unchecked {
            a[msg.sender] -= amt;
            total -= extra;
        }
    }
}
