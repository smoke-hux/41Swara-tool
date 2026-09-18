// SPDX-License-Identifier: MIT
// REVIEW GUARD 1: the first argument of an in-file `_withdraw`/`_redeem` is the RECIPIENT.
// `withdraw(a) { _withdraw(msg.sender, a); }` is an open drain, not a self-service debit,
// and must stay a Critical missing-access-control finding. The debit stem is trusted only
// when the callee's definition is not in the file; here it is, and it debits nothing.
pragma solidity 0.8.24;

contract OpenDrain {
    receive() external payable {}

    // VULNERABLE: anyone withdraws any amount to themselves.
    function withdraw(uint256 a) public {
        _withdraw(msg.sender, a);
    }

    // VULNERABLE: same shape, `redeem` stem.
    function redeem(uint256 a) public {
        _redeem(msg.sender, a);
    }

    function _withdraw(address to, uint256 a) internal {
        (bool ok, ) = to.call{value: a}("");
        require(ok, "send failed");
    }

    function _redeem(address to, uint256 a) internal {
        payable(to).transfer(a);
    }
}

contract SelfServiceVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // SAFE: the in-file helper really debits its first parameter.
    function withdraw(uint256 a) public {
        _withdraw(msg.sender, a);
    }

    function _withdraw(address from, uint256 a) internal {
        balances[from] -= a;
        (bool ok, ) = from.call{value: a}("");
        require(ok, "send failed");
    }
}
