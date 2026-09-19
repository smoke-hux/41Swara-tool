// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPair { function token0() external view returns (address); }
contract Helper {
    function sortAmount(IPair pair, address token, uint256 amount) external view returns (uint256 amount0, uint256 amount1) {
        if (pair.token0() == token) { amount0 = amount; } else { amount1 = amount; }
    }
}
