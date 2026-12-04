// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/proxy/utils/Initializable.sol";

/// Every setter below is reachable by an arbitrary caller. The modifiers restrict WHEN
/// each may run, or whether it may be re-entered -- never WHO may call it.
///
/// `setOracleOnce` carries `initializer`, which is not authorization either. It is
/// deliberately still credited: every bug that fact exposes is owned by a dedicated rule
/// (`Unprotected Initializer Function`, `Missing Initializer Modifier`,
/// `UninitializedImplementation`), so withdrawing the credit here reported no new bug and
/// only added a wrongly-titled Critical to ordinary upgradeable contracts.
contract TimingGuardsOnly is Ownable, ReentrancyGuard, Pausable, Initializable {
    address public treasury;
    uint256 public fee;
    address public oracle;

    constructor() Ownable(msg.sender) {}

    function setTreasuryReentrant(address newTreasury) external nonReentrant {
        treasury = newTreasury;
    }

    function setFeeWhenRunning(uint256 newFee) external whenNotPaused {
        fee = newFee;
    }

    function setOracleOnce(address newOracle) external initializer {
        oracle = newOracle;
    }

    /// The control: a real caller check. This one must stay silent.
    function setGuardedTreasury(address newTreasury) external onlyOwner {
        treasury = newTreasury;
    }
}
