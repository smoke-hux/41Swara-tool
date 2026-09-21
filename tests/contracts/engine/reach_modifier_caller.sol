pragma solidity ^0.8.20;

// `_payout` is reached only from a MODIFIER, which the old call graph never walked.
contract Rewards {
    mapping(address => uint256) public owed;

    modifier settle() {
        _payout(msg.sender);
        _;
    }

    function claim() external settle {}

    function _payout(address to) internal {
        uint256 amount = owed[to];
        (bool ok,) = to.call{value: amount}("");
        require(ok);
        owed[to] = 0;
    }
}
