// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ISafe} from "./interfaces/ISafe.sol";

/// @notice Safe's transaction guard interface (`Guard` in v1.4.1, `ITransactionGuard` in v1.5.0; same selectors).
///         The operation is Safe's `Enum.Operation`, which the ABI encodes as uint8.
interface ISafeTransactionGuard {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 txHash, bool success) external;
}

interface IEscapeHatchConfigs {
    function configs(address safe) external view returns (address pqOwner, uint32 delay, uint64 readyAt, uint64 nonce);
}

/// @title PQGuard
/// @notice Keeps the post-quantum signature mandatory in a Safe with several ECDSA owners. Without it, a quantum
///         attacker who derives enough ECDSA keys to meet the threshold moves funds and removes the modules; with it,
///         every Safe transaction must count the PQOwner's signature among the `threshold` signatures the Safe
///         checks. The tested hybrid setup (one ECDSA owner and the PQOwner, threshold 2) does not need it.
/// @dev The vault's PQOwner is the one its EscapeHatchModule names: one place to change when the key is rotated, and
///      the place a recovery to the backup key changes.
///      After every Safe transaction the guard checks that this PQOwner is still an owner and can still sign (a
///      contract, not an account whose key could be derived), so a transaction that swaps it must point the escape
///      hatch at the new one in the same batch. It also checks that the Safe has no fallback handler: Safe's
///      handlers answer ERC-1271 checks made in the vault's name (permits, token authorizations, orders) with any
///      `threshold` owners, without asking the guard. Module transactions (refills, the escape hatch) are not
///      guarded either, but enabling a module is a Safe transaction. Until the escape hatch names a PQOwner the
///      guard lets transactions through: a Safe that installs it too early is not locked out.
///      A single deployment serves every Safe that uses the same EscapeHatchModule.
contract PQGuard is ISafeTransactionGuard, IERC165 {
    /// @dev keccak256("fallback_manager.handler.address"), Safe's storage slot for its fallback handler.
    bytes32 internal constant FALLBACK_HANDLER_SLOT =
        0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    IEscapeHatchConfigs public immutable escapeHatch;

    /// @notice The Safe transaction does not count the PQOwner's signature among its `threshold` signatures.
    error PQSignatureRequired(address pqOwner);
    /// @notice The transaction removed the PQOwner that the escape hatch names.
    error PQOwnerRemoved(address pqOwner);
    /// @notice The escape hatch names a PQOwner that cannot give a contract signature, or could give one with a
    ///         derivable key: an account without code, or one with an EIP-7702 delegation.
    error PQOwnerCannotSign(address pqOwner);
    /// @notice The Safe has a fallback handler, which would sign for the vault without the PQOwner.
    error FallbackHandlerSet(address handler);
    error InvalidEscapeHatch();

    constructor(address escapeHatch_) {
        if (escapeHatch_.code.length == 0) revert InvalidEscapeHatch();
        escapeHatch = IEscapeHatchConfigs(escapeHatch_);
    }

    /// @notice The PQOwner whose signature `safe` needs, or zero while its escape hatch names none.
    function pqOwnerOf(address safe) public view returns (address pqOwner) {
        (pqOwner,,,) = escapeHatch.configs(safe);
    }

    /// @dev Called by the Safe after it has checked the first `threshold` signatures: a contract signature (v = 0)
    ///      among them has passed the owner's ERC-1271 check. The PQOwner cannot sign any other way, since it can
    ///      neither send transactions nor call `approveHash`.
    function checkTransaction(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes memory signatures,
        address
    ) external view override {
        address pqOwner = pqOwnerOf(msg.sender);
        if (pqOwner == address(0)) return;
        uint256 threshold = ISafe(msg.sender).getThreshold();
        if (signatures.length >= threshold * 65) {
            for (uint256 i; i < threshold; ++i) {
                // Entry i is r (32 bytes) || s (32) || v (1); a contract signature has v = 0 and the owner in r.
                bytes32 r;
                uint8 v;
                assembly ("memory-safe") {
                    let entry := add(add(signatures, 0x20), mul(i, 65))
                    r := mload(entry)
                    v := byte(0, mload(add(entry, 64)))
                }
                if (v == 0 && address(uint160(uint256(r))) == pqOwner) return;
            }
        }
        revert PQSignatureRequired(pqOwner);
    }

    function checkAfterExecution(bytes32, bool) external view override {
        address pqOwner = pqOwnerOf(msg.sender);
        if (pqOwner == address(0)) return;
        if (!ISafe(msg.sender).isOwner(pqOwner)) revert PQOwnerRemoved(pqOwner);
        if (!canSign(pqOwner)) revert PQOwnerCannotSign(pqOwner);
        address handler = fallbackHandlerOf(msg.sender);
        if (handler != address(0)) revert FallbackHandlerSet(handler);
    }

    /// @notice Whether `owner` can be the PQOwner: it has code, and that code is not an EIP-7702 delegation
    ///         (0xef0100 || address), which an ECDSA key, derivable by a quantum attacker, controls.
    function canSign(address owner) public view returns (bool) {
        uint256 size;
        uint256 prefix;
        assembly ("memory-safe") {
            size := extcodesize(owner)
            let scratch := mload(0x40)
            extcodecopy(owner, scratch, 0, 3)
            prefix := shr(232, mload(scratch))
        }
        return size > 0 && prefix != 0xef0100;
    }

    /// @notice The Safe's fallback handler, read from its storage.
    function fallbackHandlerOf(address safe) public view returns (address) {
        return address(uint160(uint256(bytes32(ISafe(safe).getStorageAt(uint256(FALLBACK_HANDLER_SLOT), 1)))));
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(ISafeTransactionGuard).interfaceId || interfaceId == type(IERC165).interfaceId;
    }
}
