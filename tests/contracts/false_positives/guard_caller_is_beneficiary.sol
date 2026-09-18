// SPDX-License-Identifier: MIT
// OVER-SUPPRESSION GUARD for the "caller-scoped authorization" evidence.
//
// The access-control rules stay quiet when the CALLER is the principal of an operation
// (the account debited, or the authority checked). Every function below mentions
// `msg.sender` too -- but as the BENEFICIARY, in an event, or behind an unguarded
// internal helper. Each one is a real missing-access-control bug and MUST stay reported.
// Deliberately free of words like "only..." so no whole-file safe pattern applies.
pragma solidity 0.8.24;

contract FreeMintToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    // VULNERABLE: anyone mints to themselves. Caller is the first argument of an
    // internal helper, but `_mint` CREDITS them.
    function mint(uint256 amount) external {
        _mint(msg.sender, amount);
    }

    function _mint(address to, uint256 amount) internal {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}

contract OpenDrain {
    receive() external payable {}

    // VULNERABLE: anyone takes the whole balance. `payable(msg.sender)` is a cast, not a
    // debit of the caller's own account.
    function withdraw() external {
        payable(msg.sender).transfer(address(this).balance);
    }
}

contract Takeover {
    address public controller;

    // VULNERABLE: anyone becomes the controller. A `transfer*` helper with the caller
    // first, but the target is privileged (ownership), not a balance.
    function transferOwnership() external {
        _transferOwnership(msg.sender);
    }

    function _transferOwnership(address next) internal {
        controller = next;
    }
}

contract SelfGrant {
    mapping(address => bool) public admins;

    // VULNERABLE: self-grant. Writing the caller's own slot is only "self-service" for
    // allowance/approval tables, not for a privilege table.
    function setAdmin() external {
        admins[msg.sender] = true;
    }
}

contract EventOnly {
    address public controller;

    event ControllerSet(address indexed by, address indexed controller);

    // VULNERABLE: the caller appears only in the event.
    function setController(address next) external {
        controller = next;
        emit ControllerSet(msg.sender, next);
    }
}

contract InternalDelegate {
    receive() external payable {}

    // VULNERABLE: forwards to an INTERNAL helper, which carries no guard of its own.
    // Delegation only counts when the sibling is public/external.
    function withdrawAll(address payable to) external {
        transferFunds(to);
    }

    function transferFunds(address payable to) internal {
        to.transfer(address(this).balance);
    }
}

contract ZeroAddressIsNotAnAuthority {
    address public treasury;

    // VULNERABLE: comparing the caller with address(0) authorizes nobody.
    function setTreasury(address next) external {
        require(msg.sender != address(0), "zero caller");
        treasury = next;
    }
}
