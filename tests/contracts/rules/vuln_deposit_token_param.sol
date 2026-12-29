// SPDX-License-Identifier: MIT
// VULNERABLE TWIN for issue #10 item 45: the deposit entry point takes the TOKEN to pull
// from as a parameter, so a caller passes a contract they control and re-enters during the
// pull before the accounting is finished (Grim Finance).
pragma solidity 0.8.24;

contract PermissiveVault {
    address public lastRecipient;
    uint256 public lastAmount;

    function depositFor(address tokenAddress, uint256 amount, address recipient) external {
        _pull(tokenAddress, amount);
        lastRecipient = recipient;
        lastAmount = amount;
    }

    function _pull(address token, uint256 amount) internal {
        (bool ok, ) = token.call(
            abi.encodeWithSignature(
                "transferFrom(address,address,uint256)",
                msg.sender,
                address(this),
                amount
            )
        );
        require(ok, "pull failed");
    }
}
