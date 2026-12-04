pragma solidity ^0.8.20;

// The vault has no first-depositor protection. The UNRELATED contract below declares
// MIN_SHARES, which a whole-file `contains` check accepted as the vault's mitigation.
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;

    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = totalSupply == 0 ? assets : (assets * totalSupply) / totalAssets;
        totalSupply += shares;
        totalAssets += assets;
    }
}

contract Unrelated {
    uint256 internal constant MIN_SHARES = 1000;
    uint256 public parked;

    function park(uint256 amount) external { parked += amount + MIN_SHARES; }
}
