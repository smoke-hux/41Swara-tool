pragma solidity ^0.8.20;

contract Forwarder {
    address public target;
    uint256 public calls;

    fallback(bytes calldata data) external payable returns (bytes memory) {
        _forward(data);
        return "";
    }

    function _forward(bytes calldata data) internal {
        (bool ok,) = target.call(data);
        require(ok);
        calls = calls + 1;
    }
}
