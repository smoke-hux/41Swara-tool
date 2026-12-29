pragma solidity 0.6.12;
contract Old {
    mapping(address => uint256) balances;
    uint256[] arr;
    function get(uint256 i) external view returns (uint256) {
        return arr[i] + balances[msg.sender];
    }
    function pay() public payable {}
    function Foo() public {}
}
