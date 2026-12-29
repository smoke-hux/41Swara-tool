pragma solidity ^0.8.20;

contract Hooked {
    uint256 public first;
    function (uint256) external returns (bool) public callback;
    uint256 public afterCallback;

    function set(uint256 v) external { first = v; afterCallback = v; }
}
