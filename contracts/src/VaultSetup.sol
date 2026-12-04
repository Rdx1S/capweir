// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {EscapeHatchModule} from "./EscapeHatchModule.sol";
import {PocketModule} from "./PocketModule.sol";

interface ISafeModuleAdmin {
    function enableModule(address module) external;
}

/// @title VaultSetup
/// @notice Configures a hybrid vault inside the Safe's creation transaction. Pass it as `to` and the encoded
///         `setup(...)` call as `data` to `Safe.setup`; the Safe delegatecalls it after its owners are set, so the
///         vault is born with its modules enabled, the escape hatch armed and the guardians registered.
/// @dev Runs only through delegatecall: `address(this)` is then the Safe, and the self-calls below pass the Safe's
///      `authorized` check because msg.sender is the Safe itself.
contract VaultSetup {
    address private immutable _self;

    error OnlyDelegateCall();

    constructor() {
        _self = address(this);
    }

    function setup(
        PocketModule pocketModule,
        EscapeHatchModule escapeHatch,
        address pqOwner,
        uint32 escapeDelay,
        address[] calldata guardians
    ) external {
        if (address(this) == _self) revert OnlyDelegateCall();
        ISafeModuleAdmin(address(this)).enableModule(address(pocketModule));
        ISafeModuleAdmin(address(this)).enableModule(address(escapeHatch));
        escapeHatch.configure(pqOwner, escapeDelay);
        for (uint256 i; i < guardians.length; ++i) {
            pocketModule.setGuardian(guardians[i], true);
        }
    }
}
