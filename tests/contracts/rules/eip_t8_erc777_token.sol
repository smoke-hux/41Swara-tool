// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ERC777} from "@openzeppelin/contracts/token/ERC777/ERC777.sol";
contract MyToken is ERC777 {
    constructor(address[] memory ops) ERC777("T", "T", ops) {}
}
