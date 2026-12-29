// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract M {
    address owner;
    bytes32 public constant DEFAULT_ADMIN_ROLE = 0x00;
    mapping(bytes32 => mapping(address => bool)) roles;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    constructor() {
        owner = msg.sender;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }
    function _grantRole(bytes32 r, address a) internal { roles[r][a] = true; }
    function exec(address target, bytes calldata data) external onlyOwner {
        (bool ok, ) = target.call(data);
        require(ok);
    }
    function depositFor(address account, uint256 value) public returns (bool) {
        return true;
    }
    function claim() external {
    }
    function liq(uint128 deltaLiquidity) external pure returns (uint128) {
        return deltaLiquidity;
    }
    function isEOA() external view returns (bool) {
        return msg.sender.code.length == 0;
    }
}
