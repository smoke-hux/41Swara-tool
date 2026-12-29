// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 39: a two-argument ERC-20 `transfer` whose bool return
// value is discarded. The native single-argument `payable(x).transfer(v)` next to it must NOT
// be reported -- it has no return value to check.
pragma solidity 0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract Payouts {
    IERC20 public token;

    function payToken(address to, uint256 amount) external {
        token.transfer(to, amount);
    }

    function payEth(address payable to, uint256 amount) external {
        to.transfer(amount);
    }
}
