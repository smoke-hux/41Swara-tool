// SPDX-License-Identifier: MIT
// REVIEW GUARD 6: capturing a transfer's return value is not checking it. `bool sent =
// token.transferFrom(..)` with `sent` never read is exactly the silent-failure bug the
// missing-return-value rules exist for. Reading it later in a guard is what excuses it.
pragma solidity 0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract Collector {
    IERC20 public immutable token;
    address public immutable vault = address(this);
    mapping(address => uint256) public credited;

    constructor(IERC20 token_) {
        token = token_;
    }

    // VULNERABLE: `sent` is captured and then ignored; a false return credits for free.
    function collectUnchecked(uint256 amount) external {
        bool sent = token.transferFrom(msg.sender, vault, amount);
        credited[msg.sender] += amount;
    }

    // SAFE: captured and then required.
    function collectChecked(uint256 amount) external {
        bool sent = token.transferFrom(msg.sender, vault, amount);
        credited[msg.sender] += amount;
        require(sent, "transfer failed");
    }

    // SAFE: captured and read in a boolean expression.
    function collectEither(uint256 amount) external returns (bool) {
        bool sent = token.transferFrom(msg.sender, vault, amount);
        bool ok = sent && amount > 0;
        if (ok) credited[msg.sender] += amount;
        return ok;
    }
}
