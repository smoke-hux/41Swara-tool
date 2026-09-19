// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
contract Staking {
    using SafeERC20 for IERC20;
    IERC20 public immutable token;
    mapping(address => uint256) public balances;
    constructor(IERC20 t) { token = t; }
    function stake(uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
    function payout(address payable to, uint256 v) external {
        require(msg.sender == address(this));
        (bool ok,) = to.call{value: v}("");
        require(ok);
        uint256 amount = v;
        emit Paid(to, amount);
    }
    event Paid(address to, uint256 amount);
}
