// SPDX-License-Identifier: MIT
// SAFE TWIN of pre08_v06_truncation_vuln.sol: multiply before dividing, and
// narrow through a bounds-checking SafeCast helper rather than a raw cast.
pragma solidity 0.6.12;

library SafeCast {
    function toUint64(uint256 value) internal pure returns (uint64) {
        require(value <= uint256(uint64(-1)), "value does not fit in 64 bits");
        return uint64(value);
    }
}

contract BoundedVault {
    using SafeCast for uint256;

    address public treasury;
    uint64 public cachedPrice;

    constructor(address _treasury) public {
        treasury = _treasury;
    }

    /// @dev Multiply first, then divide once: no intermediate truncation.
    function feeOn(uint256 amount) public pure returns (uint256) {
        return amount * 3 / 100;
    }

    /// @dev SafeCast reverts rather than wrapping when the value does not fit.
    function cachePrice(uint256 answer) public {
        require(msg.sender == treasury, "not treasury");
        cachedPrice = answer.toUint64();
    }
}
