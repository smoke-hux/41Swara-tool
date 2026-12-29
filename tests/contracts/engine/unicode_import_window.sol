pragma solidity ^0.8.20;
//  é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é�
import "./missing_base.sol"; //  é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é� é�
contract Vault {
    address public owner;
    function setOwner(address o) external { owner = o; }
}
