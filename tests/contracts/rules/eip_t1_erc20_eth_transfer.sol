// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
contract Vault {
    IERC20 public token;
    mapping(address => uint256) public bal;
    function withdrawEth(uint256 amt) external {
        bal[msg.sender] -= amt;
        payable(msg.sender).transfer(amt);
    }
    function withdrawTok(uint256 amt) external {
        bal[msg.sender] -= amt;
        bool ok = token.transfer(msg.sender, amt);
        require(ok, "fail");
    }
}
