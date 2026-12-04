// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 38: the code-size test is applied to the CALLER as an
// "EOAs only" gate, which EIP-7702 delegation breaks. Compare adv_t20_codelen.sol, where the
// same expression asks whether a CALLEE exists -- a correct check in the correct direction.
pragma solidity 0.8.24;

contract EoaGate {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        require(msg.sender.code.length == 0, "no contracts");
        balances[msg.sender] += msg.value;
    }
}
