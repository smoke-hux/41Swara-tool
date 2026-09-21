pragma solidity ^0.8.20;

interface IFeed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}

// Item 14: two DeFi findings of the same category on adjacent lines are two bugs. The
// de-duplication pass compared each new DeFi finding against the list it was appending to,
// so the second unchecked feed read (two lines below the first) was silently dropped.
//
// Deployed to Arbitrum (chain 42161), so the L2 uptime-feed rule legitimately applies to
// both reads and neither performs the check.
contract TwoFeedsOnArbitrum {
    uint256 public constant CHAIN_ID = 42161;

    IFeed public feedA;
    IFeed public feedB;

    function prices() external view returns (int256 a, int256 b) {
        (, a, , , ) = feedA.latestRoundData();
        b = a;
        (, b, , , ) = feedB.latestRoundData();
    }
}
