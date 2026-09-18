// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE
// Pattern under test: Uniswap v4 unlockCallback() guarded by onlyPoolManager / an internal helper.
// Every finding reported on this file is a suspected FALSE POSITIVE.
pragma solidity 0.8.30;

interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
    function settle() external payable returns (uint256);
}

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// Same router, SafeCallback style: modifier defined in-file.
contract V4RouterSafe {
    IPoolManager public immutable poolManager;

    error NotPoolManager();

    struct Pay {
        address token;
        address payer;
        uint256 amount;
    }

    modifier onlyPoolManager() {
        if (msg.sender != address(poolManager)) revert NotPoolManager();
        _;
    }

    constructor(IPoolManager pm) {
        poolManager = pm;
    }

    function swap(address token, uint256 amount) external {
        poolManager.unlock(abi.encode(Pay(token, msg.sender, amount)));
    }

    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        Pay memory p = abi.decode(data, (Pay));
        IERC20(p.token).transferFrom(p.payer, address(poolManager), p.amount);
        poolManager.settle();
        return "";
    }
}

/// Guard factored into an internal helper instead of a modifier.
contract V4RouterSafeHelper {
    IPoolManager public immutable poolManager;

    constructor(IPoolManager pm) {
        poolManager = pm;
    }

    function _onlyManager() internal view {
        require(msg.sender == address(poolManager), "not manager");
    }

    function unlockCallback(bytes calldata) external returns (bytes memory) {
        _onlyManager();
        poolManager.settle();
        return "";
    }
}
