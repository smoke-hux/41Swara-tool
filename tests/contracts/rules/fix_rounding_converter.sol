// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The standard Math.Rounding-parameterised ERC-4626 converter. The two returns are
/// alternative results of ONE conversion, not one quantity rounded twice.
contract Converter {
    function _convert(uint256 assets, uint256 s, uint256 a, bool roundUp)
        internal
        pure
        returns (uint256)
    {
        if (roundUp) {
            return mulDivUp(assets, s, a);
        }
        return mulDivDown(assets, s, a);
    }

    function mulDivUp(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        return (x * y + d - 1) / d;
    }

    function mulDivDown(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        return (x * y) / d;
    }
}
