// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Optional registry: anchors ONLY hashes (issuer key hash, revocation
/// hashes). No personal data is ever stored on-chain. The app's default
/// anchoring uses 0-value calldata transfers; deploy this if you want a
/// queryable registry instead.
contract ProofOfWorkRegistry {
    event Anchored(bytes32 indexed hash, uint8 kind, address indexed by);
    mapping(bytes32 => bool) public anchored;

    function anchor(bytes32 hash, uint8 kind) external {
        anchored[hash] = true;
        emit Anchored(hash, kind, msg.sender);
    }
}
