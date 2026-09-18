// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

library PythStructs {
    struct Price {
        int64 price;
        uint64 conf;
        int32 expo;
        uint256 publishTime;
    }
}

interface IPyth {
    function getPriceUnsafe(bytes32 id) external view returns (PythStructs.Price memory);
    function getPriceNoOlderThan(bytes32 id, uint256 age) external view returns (PythStructs.Price memory);
}

