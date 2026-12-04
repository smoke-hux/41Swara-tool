pragma solidity ^0.8.20;

// Two genuine, reachable balance underflows that the `Unchecked Arithmetic` exemptions
// used to delete: one behind an UNRELATED conditional, one behind a visibility keyword.
contract Vault {
    bool public paused;
    mapping(address => uint256) public balances;

    // `if (paused)` says nothing about `balances[msg.sender]` or `amount`.
    function withdraw(uint256 amount) external {
        if (paused) revert();
        unchecked {
            balances[msg.sender] -= amount;
        }
    }

    // A contract's `internal` helper writes the contract's OWN storage; its callers are
    // right here, and none of them bounds `amount`.
    function _sub(address who, uint256 amount) internal {
        unchecked {
            balances[who] -= amount;
        }
    }

    function drain(address who, uint256 amount) external {
        _sub(who, amount);
    }
}
