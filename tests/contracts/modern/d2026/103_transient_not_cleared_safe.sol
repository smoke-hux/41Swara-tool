// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IFlashBorrower {
    function onFlash(uint256 amount) external;
}

contract TransientPoolSafe {
    bool transient locked;
    address transient currentBorrower;
    uint256 transient depth;
    mapping(address => uint256) public balances;

    modifier nonReentrant() {
        require(!locked, "locked");
        locked = true;
        _;
        locked = false;
    }

    function flash(uint256 amount) external nonReentrant {
        currentBorrower = msg.sender;
        depth = 1;
        IFlashBorrower(msg.sender).onFlash(amount);
        delete currentBorrower;
        depth = 0;
    }

    function repay() external payable {
        require(currentBorrower != address(0), "no flash");
        balances[currentBorrower] += msg.value;
    }
}

/// Nested-context pattern: the previous value is saved and restored.
contract TransientContextSafe {
    address transient activeCaller;

    function run(address target, bytes calldata data) external {
        address previous = activeCaller;
        activeCaller = msg.sender;
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
        activeCaller = previous;
    }
}
