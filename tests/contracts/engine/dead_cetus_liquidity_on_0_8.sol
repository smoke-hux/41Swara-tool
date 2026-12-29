// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The Cetus $223M bug is an overflow in hand-rolled liquidity math whose own guard is
/// wrong, so 0.8's checked arithmetic is not a mitigation for it.
contract CetusStyleLiquidity {
    uint256 public reserve0;
    uint256 public reserve1;

    function provide(uint256 amount0, uint256 amount1) external returns (uint256) {
        uint256 liquidity = sqrt(amount0 * amount1);
        reserve0 += amount0;
        reserve1 += amount1;
        return liquidity;
    }

    function sqrt(uint256 y) internal pure returns (uint256 z) {
        z = y;
        if (y > 3) {
            z = y;
            uint256 x = y / 2 + 1;
            while (x < z) {
                z = x;
                x = (y / x + x) / 2;
            }
        }
    }
}
