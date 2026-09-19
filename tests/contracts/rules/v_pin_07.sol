pragma solidity 0.7.5;
contract R7 {
    uint256[] arr;
    function get(uint256 i) external view returns (uint256) {
        return arr[i];
    }
}
