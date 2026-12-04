// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IStepVesting {
    function token() external view returns (address);
    function transferVesting(address grantor, address beneficiary, uint256 amount) external;
}

// SecondSwap VestingDeployer: the caller's row in `_tokenOwner`, required in a multi-line
// `require`, is the authorization.
contract Deployer {
    mapping(address => address) private _tokenOwner;

    function transferVesting(address _grantor, address _beneficiary, uint256 _amount, address _stepVesting) external {
        require(
            _tokenOwner[msg.sender] == address(IStepVesting(_stepVesting).token()),
            "caller is not the token owner"
        );
        IStepVesting(_stepVesting).transferVesting(_grantor, _beneficiary, _amount);
    }
}

// SecondSwap StepVesting: a multi-line `require` comparing the caller directly.
contract StepVesting {
    address public tokenIssuer;
    address public manager;
    address public vestingDeployer;
    mapping(address => uint256) public totalAmount;

    function transferVesting(address _grantor, address _beneficiary, uint256 _amount) external {
        require(
            msg.sender == tokenIssuer || msg.sender == manager || msg.sender == vestingDeployer,
            "unauthorized"
        );
        totalAmount[_grantor] -= _amount;
        totalAmount[_beneficiary] += _amount;
    }
}

// Genuinely unguarded, and a once-per-caller gate that any address passes.
contract OpenDeployer {
    mapping(address => address) private _tokenOwner;

    function transferVesting(address _grantor, address _beneficiary, uint256 _amount, address _stepVesting) external {
        require(
            _tokenOwner[msg.sender] == address(0),
            "already registered"
        );
        IStepVesting(_stepVesting).transferVesting(_grantor, _beneficiary, _amount);
    }
}
