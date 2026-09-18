// SPDX-License-Identifier: MIT
// CLEAN CORPUS CASE — reusable, non-deployable code with a caret pragma.
// Pattern under test: this file declares only an interface, a library and an abstract
// contract. None of them is ever compiled or deployed on its own; each is pulled into the
// build of some concrete contract, whose pragma and compiler settings decide the bytecode
// (and which is still reported if ITS pragma floats). For reusable code a caret range is
// the correct choice, so "Floating Pragma", the PUSH0 deployment note and range-based
// compiler advisories do not apply here. Likewise "Greedy Contract" is a claim about a
// whole contract: the payable prototype in the interface receives nothing, and the
// abstract base is completed by an inheritor that supplies the withdrawal path.
// Every finding reported on this file is a suspected false positive.
pragma solidity ^0.8.20;

interface IFundable {
    function fund(bytes32 campaign) external payable;
}

library Basis {
    uint256 internal constant DENOMINATOR = 10_000;

    function share(uint256 amount, uint256 bps) internal pure returns (uint256) {
        return (amount * bps) / DENOMINATOR;
    }
}

abstract contract FundableBase is IFundable {
    mapping(bytes32 => uint256) public raised;

    event Funded(bytes32 indexed campaign, address indexed from, uint256 amount);

    function fund(bytes32 campaign) external payable override {
        raised[campaign] += msg.value;
        emit Funded(campaign, msg.sender, msg.value);
    }

    /// Inheritors decide who may release funds and to whom.
    function _release(bytes32 campaign, address payable to) internal virtual;
}
