// SPDX-License-Identifier: MIT
// A public `mint` in an ERC-20 child was excused twice over: by name ("standard ERC-20
// function") and because its body calls `_mint(` ("forwards to a same-name overload").
pragma solidity 0.8.24;

abstract contract ERC20 {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function _mint(address to, uint256 amount) internal {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function _burn(address from, uint256 amount) internal {
        balanceOf[from] -= amount;
        totalSupply -= amount;
    }
}

contract FreeMint is ERC20 {
    function mint(
        address to,
        uint256 amount
    ) external {
        _mint(to, amount);
    }
}

contract GuardedMint is ERC20 {
    function mint(
        address to,
        uint256 amount
    ) external onlyOwner {
        _mint(to, amount);
    }

    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}
