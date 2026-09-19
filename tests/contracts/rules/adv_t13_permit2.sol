// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface ISignatureTransfer {
    struct TokenPermissions { address token; uint256 amount; }
    struct PermitTransferFrom { TokenPermissions permitted; uint256 nonce; uint256 deadline; }
    struct SignatureTransferDetails { address to; uint256 requestedAmount; }
    function permitTransferFrom(PermitTransferFrom memory permit, SignatureTransferDetails calldata transferDetails, address owner, bytes calldata signature) external;
}
contract Permit2User {
    ISignatureTransfer public immutable permit2;
    mapping(address => uint256) public balances;
    constructor(ISignatureTransfer p) { permit2 = p; }
    function depositWithPermit(ISignatureTransfer.PermitTransferFrom calldata permit, bytes calldata signature) external {
        permit2.permitTransferFrom(permit, ISignatureTransfer.SignatureTransferDetails({to: address(this), requestedAmount: permit.permitted.amount}), msg.sender, signature);
        balances[msg.sender] += permit.permitted.amount;
    }
}
