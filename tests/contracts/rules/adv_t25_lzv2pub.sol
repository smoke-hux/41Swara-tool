// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
struct Origin { uint32 srcEid; bytes32 sender; uint64 nonce; }
interface ILayerZeroEndpointV2 { function send(bytes calldata) external; }
contract MyOApp {
    ILayerZeroEndpointV2 public immutable endpoint;
    mapping(uint32 => bytes32) public peers;
    string public data;
    constructor(ILayerZeroEndpointV2 e) { endpoint = e; }
    function lzReceive(Origin calldata _origin, bytes32 _guid, bytes calldata _message, address _executor, bytes calldata _extraData) public payable {
        require(msg.sender == address(endpoint), "OnlyEndpoint");
        require(peers[_origin.srcEid] == _origin.sender, "OnlyPeer");
        data = abi.decode(_message, (string));
    }
}
