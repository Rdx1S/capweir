// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

/// @title PQOwner
/// @notice A post-quantum co-signer. It holds one 32-byte hash-based public key (SLH-DSA by default) and answers
///         ERC-1271 queries, so an unmodified Safe can list it as an owner next to a hardware-wallet ECDSA key.
///         With threshold 2 of {ECDSA owner, PQOwner} every Safe transaction needs both signatures: a classical
///         attacker must steal both keys, and a quantum attacker who derives the ECDSA key still cannot sign.
/// @dev The key never signs the queried hash directly. It signs `digest(hash)`, which binds the hash to this
///      contract and chain, so a signature cannot be replayed through another PQOwner holding the same key.
///      The public key is immutable: rotating it means swapping this owner for a new PQOwner through the Safe.
contract PQOwner {
    /// @dev ERC-1271 `isValidSignature(bytes32,bytes)`; Safe >= 1.5.0 and most protocols call this form.
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    /// @dev Legacy `isValidSignature(bytes,bytes)`; Safe <= 1.4.1 calls this form with the EIP-712 preimage.
    bytes4 internal constant LEGACY_ERC1271_MAGIC = 0x20c13b0b;
    bytes4 internal constant INVALID = 0xffffffff;

    bytes32 public constant DOMAIN_TAG = keccak256("PQOwner.v1");

    IPQVerifier public immutable verifier;
    bytes32 public immutable publicKey;

    error InvalidVerifier();
    error InvalidPublicKey();

    constructor(IPQVerifier verifier_, bytes32 publicKey_) {
        if (address(verifier_).code.length == 0) revert InvalidVerifier();
        if (publicKey_ == bytes32(0)) revert InvalidPublicKey();
        verifier = verifier_;
        publicKey = publicKey_;
    }

    /// @notice The 32-byte message the post-quantum key signs to approve `hash`.
    function digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TAG, block.chainid, address(this), hash));
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _isValid(hash, signature) ? ERC1271_MAGIC : INVALID;
    }

    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _isValid(keccak256(data), signature) ? LEGACY_ERC1271_MAGIC : INVALID;
    }

    function _isValid(bytes32 hash, bytes calldata signature) internal view returns (bool) {
        return verifier.verify(abi.encodePacked(publicKey), digest(hash), signature);
    }
}
