// SPDX-License-Identifier: MIT
// EXPECT: PragmaIssues, ArithmeticIssues, PrecisionLoss, UnsafeDowncast
// EXPECT: GasOptimization
// VULN CORPUS CASE — a fee vault pinned to Solidity 0.6.x, the last generation
// before checked arithmetic. It divides before it multiplies, narrows a 256-bit
// oracle answer into a packed 64-bit cache, subtracts without a floor, and pays
// out through the 2300-gas `.transfer()` stipend (SWC-101).
pragma solidity 0.6.12;

contract LegacyFeeVault {
    address payable public treasury;
    uint256 public totalDeposits;
    uint64 public cachedPrice;
    uint64 public cachedAt;

    mapping(address => uint256) public deposits;

    event Deposit(address indexed who, uint256 amount);
    event Withdrawn(address indexed who, uint256 amount);

    constructor(address payable _treasury) public {
        require(_treasury != address(0), "zero treasury");
        treasury = _treasury;
    }

    modifier onlyTreasury() {
        require(msg.sender == treasury, "not treasury");
        _;
    }

    function deposit() external payable {
        deposits[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    // VULNERABLE: divide before multiply. Integer division truncates first, so
    // every deposit below 100 wei pays no fee at all and everything above it is
    // rounded down to the nearest whole percent before the 3x is applied.
    function feeOn(uint256 amount) public pure returns (uint256) {
        return amount / 100 * 3;
    }

    // VULNERABLE: unchecked subtraction. `amount` greater than the recorded
    // deposit underflows `remaining` to ~2**256 and the depositor is left with a
    // balance larger than the whole vault.
    function withdraw(uint256 amount) external {
        uint256 deposited = deposits[msg.sender];
        uint256 remaining = deposited - amount;
        deposits[msg.sender] = remaining;
        totalDeposits -= amount;
        emit Withdrawn(msg.sender, amount);
        msg.sender.transfer(amount);
    }

    // VULNERABLE: a 256-bit signed oracle answer is narrowed to 64 bits with no
    // bounds check. Anything above 2**64-1 wraps silently, so the vault prices
    // its assets off a truncated number.
    function cachePrice(int256 answer) external onlyTreasury {
        cachedPrice = uint64(uint256(answer));
        cachedAt = uint64(block.timestamp);
    }

    // VULNERABLE: `.transfer()` forwards only the 2300-gas stipend; the moment
    // `treasury` becomes a contract with a non-trivial fallback, fees are stuck.
    function collectFees(uint256 amount) external onlyTreasury {
        treasury.transfer(amount);
    }
}
