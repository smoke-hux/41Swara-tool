// SPDX-License-Identifier: MIT
// EXPECT: PragmaIssues, ArithmeticIssues, UnsafeExternalCalls
// VULN CORPUS CASE — a staking pool pinned to Solidity 0.7.x, the last release
// series without checked arithmetic. The reward maths wraps, the epoch counter
// wraps, and a hand-rolled assembly helper overwrites the free memory pointer at
// 0x40 instead of advancing it (SWC-101).
pragma solidity 0.7.6;

interface IStakeToken {
    function balanceOf(address account) external view returns (uint256);

    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

contract LegacyStakingPool {
    IStakeToken public stakeToken;
    address public operator;

    uint256 public rewardRate;
    uint256 public epoch;
    uint256 public activeStakers;
    uint256 public poolCap;

    mapping(address => uint256) public staked;
    mapping(address => uint256) public rewardDebt;

    constructor(IStakeToken _stakeToken, uint256 _rewardRate) {
        operator = msg.sender;
        stakeToken = _stakeToken;
        rewardRate = _rewardRate;
    }

    modifier onlyOperator() {
        require(msg.sender == operator, "not operator");
        _;
    }

    // VULNERABLE: `duration * rate` is unchecked multiplication on 0.7.x. A long
    // enough stake wraps the product, so the reward owed collapses to a handful
    // of wei — or, with an operator-set rate, explodes past the pool's reserves.
    function pendingReward(uint256 duration, uint256 rate) public pure returns (uint256) {
        uint256 reward = duration * rate;
        return reward;
    }

    // VULNERABLE: the pool-cap check adds to a live token balance with no
    // overflow guard, so an `amount` near 2**256 wraps the sum below the cap and
    // the deposit is accepted.
    function withinCap(uint256 amount) public view returns (bool) {
        return stakeToken.balanceOf(address(this)) + amount <= poolCap;
    }

    function stake(uint256 amount) external {
        require(withinCap(amount), "cap exceeded");
        staked[msg.sender] += amount;
        rewardDebt[msg.sender] += amount;
        require(stakeToken.transferFrom(msg.sender, address(this), amount), "transfer failed");
    }

    // VULNERABLE: unchecked increment. Nothing stops `epoch` from wrapping back
    // to zero, which replays every epoch-keyed reward accrual from the start.
    function advanceEpoch() external onlyOperator {
        epoch++;
    }

    // VULNERABLE: unchecked decrement. Called for an address that never staked
    // and `activeStakers` underflows to 2**256-1.
    function retireStaker() external onlyOperator {
        activeStakers--;
    }

    // VULNERABLE: the free memory pointer at 0x40 is OVERWRITTEN with the start
    // of the scratch area instead of being advanced past the bytes just written.
    // Every later allocation in the transaction hands back memory this helper is
    // still using, so the encoded payload is silently corrupted.
    function encodeClaim(address who, uint256 amount) public pure returns (bytes memory out) {
        assembly {
            let free := mload(0x40)
            mstore(free, who)
            mstore(add(free, 0x20), amount)
            mstore(0x40, free)
            out := free
        }
    }
}
