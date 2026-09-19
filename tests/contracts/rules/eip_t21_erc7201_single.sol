// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract S {
    /// @custom:storage-location erc7201:example.main
    struct MainStorage { uint256 x; }
    bytes32 private constant MAIN_STORAGE_LOCATION = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;
    function _get() private pure returns (MainStorage storage $) { assembly { $.slot := MAIN_STORAGE_LOCATION } }
}
