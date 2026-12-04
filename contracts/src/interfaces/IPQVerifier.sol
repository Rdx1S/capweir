// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

/// @title IPQVerifier
/// @notice A stateless verifier for one post-quantum signature scheme.
/// @dev Owners and modules depend on this interface only, so a scheme can be swapped (for example a cheaper
///      limited-signature SLH-DSA parameter set, or leanSPHINCS once EIP-8141 frames are live) without
///      touching the account logic.
interface IPQVerifier {
    /// @notice Identifier of the scheme, e.g. `keccak256("SLH-DSA-SHA2-128s")`.
    function scheme() external pure returns (bytes32);

    /// @notice Returns true iff `sig` is a valid signature by `pk` over the 32-byte `message`.
    /// @dev Must return false (not revert) for malformed lengths.
    function verify(bytes calldata pk, bytes32 message, bytes calldata sig) external view returns (bool);
}
