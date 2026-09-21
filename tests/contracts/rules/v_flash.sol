// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract F {
    address pool;
    function onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes calldata data) external returns (bytes32) {
        require(msg.sender == pool, "pool");
        require(initiator == address(this), "init");
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
    function swapExactTokens(uint256 amountIn, uint256 minOut, uint256 deadline) external {
        require(block.timestamp <= deadline);
    }
    function isValidSignature(bytes32 hash, bytes memory sig) external view returns (bytes4) {
        return 0x1626ba7e;
    }
    function initialize(address a) external initializer {}
    modifier initializer() { _; }
    constructor() { _disableInitializers(); }
    function _disableInitializers() internal {}
    function cast(uint256 x) external pure returns (uint128) { return uint128(x); }
}
