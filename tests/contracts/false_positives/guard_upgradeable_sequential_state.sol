// SPDX-License-Identifier: MIT
// OVER-SUPPRESSION GUARD for upgradeable storage-layout findings.
//
// Layout findings are suppressed for contracts with a `__gap`, with ERC-7201 namespaced
// storage, or with no slot-occupying state of their own. `TreasuryV1` has none of those
// excuses: it is upgradeable, keeps ordinary sequential state, and reserves no gap. It
// MUST stay reported. `StatelessModule` is the control: immutables and constants only.
pragma solidity 0.8.24;

abstract contract Initializable {
    bool private _initialized;

    modifier initializer() {
        require(!_initialized, "already initialized");
        _initialized = true;
        _;
    }
}

contract TreasuryV1 is Initializable {
    address public operator;
    uint256 public dailyLimit;
    mapping(address => uint256) public spentToday;

    function initialize(address operator_, uint256 dailyLimit_) external initializer {
        require(operator_ != address(0), "zero operator");
        operator = operator_;
        dailyLimit = dailyLimit_;
    }
}

contract StatelessModule is Initializable {
    uint256 public constant VERSION = 1;
    address public immutable deployer;

    constructor() {
        deployer = msg.sender;
    }

    function version() external pure returns (uint256) {
        uint256 current = VERSION;
        return current;
    }
}
