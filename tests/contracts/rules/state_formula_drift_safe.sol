// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VestingConsistent {
    struct Schedule {
        uint256 total;
        uint256 claimed;
        uint256 stepsClaimed;
        uint256 rate;
    }
    uint256 public constant NUM_STEPS = 10;
    address public manager;
    mapping(address => Schedule) internal schedules;

    // Creation omits `claimed`/`stepsClaimed` (both zero here): never reported.
    function create(address who, uint256 amount) external {
        require(msg.sender == manager, "manager");
        schedules[who] = Schedule({total: amount, claimed: 0, stepsClaimed: 0, rate: amount / NUM_STEPS});
    }

    function topUp(address who, uint256 amount) external {
        require(msg.sender == manager, "manager");
        Schedule storage s = schedules[who];
        s.total += amount;
        s.rate = (s.total - s.claimed) / (NUM_STEPS - s.stepsClaimed);
    }

    function transferPart(address from, uint256 amount) external {
        require(msg.sender == manager, "manager");
        Schedule storage s = schedules[from];
        s.total -= amount;
        s.rate = (s.total - s.claimed) / (NUM_STEPS - s.stepsClaimed);
    }
}
