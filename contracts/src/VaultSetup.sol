// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {EscapeHatchModule} from "./EscapeHatchModule.sol";
import {PocketModule} from "./PocketModule.sol";
import {PQGuard} from "./PQGuard.sol";

interface ISafeModuleAdmin {
    function enableModule(address module) external;
    function setGuard(address guard) external;
}

/// @title VaultSetup
/// @notice Configures a hybrid vault inside the Safe's creation transaction. Pass it as `to` and the encoded
///         `setup(...)` call as `data` to `Safe.setup`; the Safe delegatecalls it after its owners are set, so the
///         vault is born with its modules enabled, the escape hatch armed, the backup post-quantum key named (when
///         there is one) and the guardians registered, and, when it has several ECDSA owners, with a PQGuard that
///         keeps the post-quantum signature mandatory.
/// @dev Runs only through delegatecall: `address(this)` is then the Safe, and the self-calls below pass the Safe's
///      `authorized` check because msg.sender is the Safe itself.
contract VaultSetup {
    /// @dev keccak256("fallback_manager.handler.address"), Safe's storage slot for its fallback handler.
    bytes32 internal constant FALLBACK_HANDLER_SLOT =
        0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    address private immutable _self;

    error OnlyDelegateCall();
    /// @notice The guard is not a PQGuard for this escape hatch: it would let every transaction through.
    error GuardMismatch();
    /// @notice A fallback handler would sign for the vault (ERC-1271) without the PQOwner, around the guard.
    error FallbackHandlerWithGuard();
    /// @notice The PQOwner cannot give the contract signature the guard requires.
    error PQOwnerCannotSign();

    constructor() {
        _self = address(this);
    }

    function setup(
        PocketModule pocketModule,
        EscapeHatchModule escapeHatch,
        address pqOwner,
        uint32 escapeDelay,
        address backup,
        address[] calldata guardians,
        address guard
    ) external {
        if (address(this) == _self) revert OnlyDelegateCall();
        ISafeModuleAdmin(address(this)).enableModule(address(pocketModule));
        ISafeModuleAdmin(address(this)).enableModule(address(escapeHatch));
        escapeHatch.configure(pqOwner, escapeDelay);
        if (backup != address(0)) escapeHatch.setBackup(backup);
        for (uint256 i; i < guardians.length; ++i) {
            pocketModule.setGuardian(guardians[i], true);
        }
        // Last, so that the escape hatch already names the PQOwner the guard will require.
        if (guard != address(0)) {
            if (PQGuard(guard).pqOwnerOf(address(this)) != pqOwner) revert GuardMismatch();
            if (!PQGuard(guard).canSign(pqOwner)) revert PQOwnerCannotSign();
            address handler;
            bytes32 slot = FALLBACK_HANDLER_SLOT;
            assembly ("memory-safe") {
                handler := sload(slot) // the Safe's storage: this runs by delegatecall
            }
            if (handler != address(0)) revert FallbackHandlerWithGuard();
            ISafeModuleAdmin(address(this)).setGuard(guard);
        }
    }
}
