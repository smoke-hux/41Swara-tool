// SPDX-License-Identifier: MIT
// Synthetic reporting example. Intentionally unsafe; not intended for deployment.
pragma solidity 0.8.30;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract ReviewCandidates {
    function route(IERC20 token, address from, address to, uint256 amount) external {
        require(token.transferFrom(from, to, amount));
    }

    function notify(address callback, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory response) = callback.call{gas: 50000}(payload);
        return ok && response.length > 0;
    }
}
