pragma solidity >=0.7.0 <0.7.6;

contract Indexer {
    uint256[] public items;

    function at(uint256 i) external view returns (uint256) {
        return items[i];
    }
}
