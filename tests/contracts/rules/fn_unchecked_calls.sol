// SPDX-License-Identifier: MIT
// Unchecked call / send results the line-based detector missed, then checked shapes
// that must stay silent.
pragma solidity 0.8.24;

interface IERC777 {
    function send(address to, uint256 amount, bytes calldata data) external;
}

contract Payouts {
    event Sent(bool ok);

    function sendIgnored(address to, uint256 v) external {
        payable(to).send(v);
    }

    function callValueIgnored(address to, uint256 v) external {
        (bool ok, ) = payable(to).call{value: v}("");
    }

    function multilineCall(address target, bytes calldata data, uint256 v) external {
        target.call{value: v}(
            data
        );
    }

    function onlyEmitted(address to, uint256 v) external {
        (bool success, ) = to.call{value: v}("");
        emit Sent(success);
    }

    // --- checked: must stay silent ---

    function checkedCall(address to, uint256 v) external {
        (bool ok, ) = to.call{value: v}("");
        require(ok, "call failed");
    }

    function checkedSend(address to, uint256 v) external {
        if (!payable(to).send(v)) revert();
    }

    function returned(address t, bytes calldata data) external returns (bool) {
        (bool ok, ) = t.call(data);
        return ok;
    }

    function erc777Send(IERC777 token, address to, uint256 v) external {
        token.send(to, v, "");
    }
}
