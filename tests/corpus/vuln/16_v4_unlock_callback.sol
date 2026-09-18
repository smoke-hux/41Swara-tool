// SPDX-License-Identifier: MIT
// EXPECT: UniswapV4UnlockCallbackUnprotected
// VULN CORPUS CASE - Uniswap v4 router whose unlockCallback() has no PoolManager caller check.
pragma solidity 0.8.30;

interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
    function take(address currency, address to, uint256 amount) external;
    function settle() external payable returns (uint256);
}

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// Router whose unlock callback can be called by anyone.
contract V4RouterVuln {
    IPoolManager public immutable poolManager;

    struct Pay {
        address token;
        address payer;
        uint256 amount;
    }

    constructor(IPoolManager pm) {
        poolManager = pm;
    }

    function swap(address token, uint256 amount) external {
        poolManager.unlock(abi.encode(Pay(token, msg.sender, amount)));
    }

    // VULNERABLE: no onlyPoolManager. `msg.sender` is USED (as the manager) but
    // never CHECKED, so a direct caller supplies `payer` = any approver.
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(data.length >= 96, "short data");
        Pay memory p = abi.decode(data, (Pay));
        IERC20(p.token).transferFrom(p.payer, msg.sender, p.amount);
        IPoolManager(msg.sender).settle();
        return "";
    }
}
