// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IERC20Permit {
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
}

contract PermitVaultVuln {
    IERC20Permit public immutable token;
    mapping(address => uint256) public shares;

    constructor(IERC20Permit t) {
        token = t;
    }

    // VULNERABLE: bare permit; a front-run replay makes the whole deposit revert.
    function depositWithPermit(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        token.permit(msg.sender, address(this), amount, deadline, v, r, s);
        require(token.transferFrom(msg.sender, address(this), amount), "pull failed");
        shares[msg.sender] += amount;
    }
}
