// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@account-abstraction/contracts/interfaces/IAccount.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
contract SimpleAccount is IAccount {
    address public immutable entryPoint;
    address public owner;
    constructor(address ep, address o) { entryPoint = ep; owner = o; }
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds) external override returns (uint256 validationData) {
        require(msg.sender == entryPoint, "not entrypoint");
        address signer = ECDSA.recover(userOpHash, userOp.signature);
        if (signer != owner) validationData = 1;
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }
}
