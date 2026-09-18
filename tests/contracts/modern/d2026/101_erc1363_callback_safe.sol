// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract StakingReceiverSafe {
    address public immutable acceptedToken;
    mapping(address => uint256) public staked;

    constructor(address t) {
        acceptedToken = t;
    }

    function onTransferReceived(address, address from, uint256 amount, bytes calldata)
        external
        returns (bytes4)
    {
        require(msg.sender == acceptedToken, "untrusted token");
        staked[from] += amount;
        return this.onTransferReceived.selector;
    }
}

/// Credit keyed by the calling token: sound without a require.
contract MultiTokenReceiverSafe {
    mapping(address => mapping(address => uint256)) public staked;

    function onTransferReceived(address, address from, uint256 amount, bytes calldata)
        external
        returns (bytes4)
    {
        staked[msg.sender][from] += amount;
        return this.onTransferReceived.selector;
    }
}

/// Only a local variable and an event: no storage effect.
contract LoggingReceiverSafe {
    event Received(address from, uint256 amount, bytes4 tag);

    function onTransferReceived(address, address from, uint256 amount, bytes calldata data)
        external
        returns (bytes4)
    {
        bytes4 tag = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        emit Received(from, amount, tag);
        return this.onTransferReceived.selector;
    }
}

/// Stateless acknowledgement: nothing to steal.
contract AckOnlyReceiverSafe {
    function onTransferReceived(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0x88a7ca5c;
    }
}
