// SPDX-License-Identifier: MIT
// EXPECT: ReadOnlyReentrancy
// VULN CORPUS CASE — Curve-style read-only reentrancy. `removeLiquidity` sends ETH
// before it burns the caller's LP supply, so while the recipient's fallback runs,
// `getVirtualPrice()` divides the reduced balance by the not-yet-reduced supply. A
// lending market pricing collateral from that view reads a deflated price.
pragma solidity 0.8.24;

contract EthPool {
    uint256 public totalSupply;
    mapping(address => uint256) public lpBalance;

    function addLiquidity() external payable {
        lpBalance[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function getVirtualPrice() external view returns (uint256) {
        if (totalSupply == 0) return 1e18;
        return (address(this).balance * 1e18) / totalSupply;
    }

    // VULNERABLE: interaction before effects; the view is stale during the callback.
    function removeLiquidity(uint256 lp) external {
        require(lpBalance[msg.sender] >= lp, "insufficient");
        uint256 amount = (address(this).balance * lp) / totalSupply;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        lpBalance[msg.sender] -= lp;
        totalSupply -= lp;
    }
}
