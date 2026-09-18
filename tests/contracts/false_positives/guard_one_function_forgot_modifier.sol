// SPDX-License-Identifier: MIT
// OVER-SUPPRESSION GUARD for whole-file "safe patterns".
//
// The most common real access-control bug is not a contract with no access control. It
// is a contract where every privileged function carries its modifier except one. A
// mitigation may therefore excuse a finding only when it is LOCAL to that finding: on the
// enclosing function's header, in its body, or in a modifier/helper it invokes.
//
// Each contract below has correctly guarded functions and ONE twin that forgot. The
// guarded ones must stay quiet; the forgotten one MUST be reported -- the guarded
// neighbours are exactly what used to silence it.
pragma solidity 0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

library SafeERC20 {
    function safeTransfer(IERC20 token, address to, uint256 amount) internal {
        require(token.transfer(to, amount), "transfer failed");
    }
}

abstract contract Guards {
    address public owner;
    mapping(bytes32 => mapping(address => bool)) private _roles;
    uint256 private _status = 1;

    bytes32 public constant FEE_ROLE = keccak256("FEE_ROLE");

    modifier onlyOwner() {
        _checkOwner();
        _;
    }

    modifier onlyRole(bytes32 role) {
        require(_roles[role][msg.sender], "missing role");
        _;
    }

    modifier nonReentrant() {
        require(_status == 1, "reentrant");
        _status = 2;
        _;
        _status = 1;
    }

    function _checkOwner() internal view {
        require(msg.sender == owner, "not owner");
    }
}

contract Treasury is Guards {
    address public treasury;
    address public oracle;
    address public keeper;
    address public feeRecipient;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
    }

    // Guarded: modifier on the header.
    function setTreasury(address next) external onlyOwner {
        treasury = next;
    }

    // Guarded: role modifier on the header.
    function setFeeBps(uint256 next) external onlyRole(FEE_ROLE) {
        feeBps = next;
    }

    // Guarded: inline check through an in-file helper, no modifier at all.
    function setOracle(address next) external {
        _checkOwner();
        oracle = next;
    }

    // Guarded: inline caller comparison.
    function setKeeper(address next) external {
        require(msg.sender == owner, "not owner");
        keeper = next;
    }

    // VULNERABLE: the twin that forgot. Anyone redirects the fees.
    function setFeeRecipient(address next) external {
        feeRecipient = next;
    }
}

contract Payouts is Guards {
    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }

    // Guarded: `nonReentrant` on the header (interaction before effect, but locked).
    function withdrawLocked() external nonReentrant {
        uint256 amount = credit[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        credit[msg.sender] = 0;
    }

    // VULNERABLE: the same body without the lock -- classic reentrancy.
    function withdrawUnlocked() external {
        uint256 amount = credit[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        credit[msg.sender] = 0;
    }
}

contract Sweeper is Guards {
    using SafeERC20 for IERC20;

    // Goes through the reverting wrapper.
    function sweepSafe(IERC20 token, address to, uint256 amount) external onlyOwner {
        token.safeTransfer(to, amount);
    }

    // VULNERABLE: raw call, return value dropped -- `using SafeERC20` does not help here.
    function sweepRaw(IERC20 token, address to, uint256 amount) external onlyOwner {
        token.transfer(to, amount);
    }
}
