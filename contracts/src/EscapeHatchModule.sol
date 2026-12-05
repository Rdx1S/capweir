// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ISafe} from "./interfaces/ISafe.sol";

/// @title EscapeHatchModule
/// @notice The ways out. In the hybrid setup every Safe transaction needs the ECDSA owner AND the post-quantum owner,
///         so losing either key would lock the vault, and a broken ECDSA would leave it half-protected.
///         - Escape: when ECDSA can no longer be trusted, or its key is lost, the post-quantum key alone starts a
///           timelocked migration; after `delay` anyone executes it, which removes every other owner and leaves the
///           PQOwner as the sole owner with threshold 1.
///         - Recovery: when the post-quantum key is lost, a backup post-quantum key, kept offline and not an owner,
///           starts a timelocked recovery; after `delay` anyone executes it, which puts the backup in the PQOwner's
///           place, among the owners and in this module (a PQGuard follows). Both lost: recover, then escape.
///         The Safe address, balances and positions stay where they are. Either runs from its readyAt for one more
///         `delay`, then lapses and must be started again, so a start that could not run in time (the module
///         disabled, a guard in its way) never runs more than `delay` after it became ready.
///
///         Why the asymmetry is safe:
///         - A quantum attacker who derived the ECDSA key can start neither (both need a post-quantum key) and can
///           cancel neither (cancelling is a Safe transaction, so it needs both keys).
///         - A classical thief who copied the PQ key or the backup can start one, but the owner, who holds both keys,
///           cancels it during the delay and replaces the copied key. Monitoring `Initiated` and `RecoveryInitiated`
///           is part of the setup.
///         - The escape hatch comes first: a recovery does not run while a migration is pending, and a migration that
///           runs drops a pending recovery. An owner who lost the ECDSA key thus escapes with the PQ key even if a
///           leaked backup started a recovery, provided the escape starts within `delay` of `RecoveryInitiated`. The
///           backup helps when the PQ key is lost and no one else holds it; a thief holding the PQ key wins as before.
/// @dev A single deployment serves many Safes; each Safe enables it as a module and calls `configure`, then
///      optionally `setBackup`. Reconfiguring consumes the signatures made for the old configuration.
contract EscapeHatchModule is EIP712 {
    struct Config {
        address pqOwner;
        uint32 delay;
        uint64 readyAt; // 0 when no migration is pending
        uint64 nonce; // consumed by every initiation
    }

    struct Recovery {
        address backup; // a PQOwner that is not an owner of the Safe; 0 when none is named
        uint64 readyAt; // 0 when no recovery is pending
        uint64 nonce; // consumed by every recovery initiation
    }

    uint32 public constant MIN_DELAY = 1 days;
    bytes32 public constant INITIATE_TYPEHASH = keccak256("Initiate(address safe,uint64 nonce,uint256 deadline)");
    bytes32 public constant RECOVER_TYPEHASH = keccak256("Recover(address safe,uint64 nonce,uint256 deadline)");
    address internal constant SENTINEL_OWNERS = address(0x1);
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant LEGACY_ERC1271_MAGIC = 0x20c13b0b;

    mapping(address safe => Config) public configs;
    mapping(address safe => Recovery) public recoveries;

    event Configured(address indexed safe, address indexed pqOwner, uint32 delay);
    event Initiated(address indexed safe, uint64 readyAt);
    event Cancelled(address indexed safe);
    event Executed(address indexed safe, address indexed pqOwner);
    event BackupSet(address indexed safe, address indexed backup);
    event RecoveryInitiated(address indexed safe, address indexed backup, uint64 readyAt);
    event RecoveryCancelled(address indexed safe);
    event RecoveryExecuted(address indexed safe, address indexed lostPqOwner, address indexed pqOwner);

    error InvalidConfig();
    error NotConfigured();
    error AlreadyPending();
    error NotPending();
    error TooEarly();
    error SignatureExpired();
    error InvalidSignature();
    error ExecutionFailed();
    /// @notice The migration or recovery was not executed within `delay` of its readyAt: start it again.
    error Lapsed();
    /// @notice A migration is pending, and the escape hatch comes before a recovery.
    error MigrationPending();

    constructor() EIP712("EscapeHatchModule", "1") {}

    /// @notice Sets the post-quantum owner and the delay. msg.sender is the Safe. Clears a pending migration and a
    ///         pending recovery, which would replace the PQOwner set here, and consumes the signatures made for either
    ///         start that were never relayed; a backup set as PQOwner is used up.
    function configure(address pqOwner, uint32 delay) external {
        if (
            delay < MIN_DELAY || !_isContract(pqOwner) || !ISafe(msg.sender).isOwner(pqOwner)
                || !_answersErc1271(pqOwner)
        ) revert InvalidConfig();
        Config storage c = configs[msg.sender];
        c.pqOwner = pqOwner;
        c.delay = delay;
        c.readyAt = 0;
        unchecked {
            ++c.nonce;
        }
        emit Configured(msg.sender, pqOwner, delay);
        Recovery storage r = recoveries[msg.sender];
        unchecked {
            ++r.nonce;
        }
        if (r.readyAt != 0) {
            r.readyAt = 0;
            emit RecoveryCancelled(msg.sender);
        }
        if (r.backup == pqOwner) {
            r.backup = address(0);
            emit BackupSet(msg.sender, address(0));
        }
    }

    /// @notice Starts the migration with the PQOwner's signature over Initiate(safe, nonce, deadline).
    ///         Anyone can relay it: the post-quantum key does not need to send a transaction.
    function initiate(address safe, uint256 deadline, bytes calldata pqSignature) external {
        Config storage c = configs[safe];
        if (c.pqOwner == address(0)) revert NotConfigured();
        if (_live(c.readyAt, c.delay)) revert AlreadyPending();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (IERC1271(c.pqOwner).isValidSignature(initiateDigest(safe, deadline), pqSignature) != ERC1271_MAGIC) {
            revert InvalidSignature();
        }
        unchecked {
            ++c.nonce;
        }
        uint64 readyAt = uint64(block.timestamp) + c.delay;
        c.readyAt = readyAt;
        emit Initiated(safe, readyAt);
    }

    /// @notice Cancels a pending (or lapsed) migration. msg.sender is the Safe, so this needs its full threshold.
    function cancel() external {
        Config storage c = configs[msg.sender];
        if (c.readyAt == 0) revert NotPending();
        c.readyAt = 0;
        emit Cancelled(msg.sender);
    }

    /// @notice Completes a migration whose delay has passed, within `delay` after it: every owner except the PQOwner
    ///         is removed and the threshold becomes 1. A pending recovery is dropped: the escape hatch comes first.
    function execute(address safe) external {
        Config storage c = configs[safe];
        uint256 readyAt = c.readyAt;
        if (readyAt == 0) revert NotPending();
        if (block.timestamp < readyAt) revert TooEarly();
        if (block.timestamp > readyAt + c.delay) revert Lapsed();
        c.readyAt = 0;
        Recovery storage r = recoveries[safe];
        if (r.readyAt != 0) {
            r.readyAt = 0;
            emit RecoveryCancelled(safe);
        }

        address pqOwner = c.pqOwner;
        if (!ISafe(safe).isOwner(pqOwner)) revert InvalidConfig();
        address[] memory owners = ISafe(safe).getOwners();
        emit Executed(safe, pqOwner);
        // Walk the owner list in order; removing an owner keeps `prev` pointing at the last owner that stays.
        address prev = SENTINEL_OWNERS;
        for (uint256 i; i < owners.length; ++i) {
            address owner = owners[i];
            if (owner == pqOwner) {
                prev = owner;
                continue;
            }
            bool ok = ISafe(safe)
                .execTransactionFromModule(
                    safe,
                    0,
                    abi.encodeWithSignature("removeOwner(address,address,uint256)", prev, owner, 1),
                    ISafe.Operation.Call
                );
            if (!ok) revert ExecutionFailed();
        }
    }

    /// @notice Names the backup post-quantum owner that can replace a lost PQOwner, or none (zero). msg.sender is
    ///         the Safe, after `configure`. Clears a pending recovery and consumes the recovery signatures made before.
    /// @dev The backup is a PQOwner contract that is not an owner of the Safe: it approves no transaction, so it can
    ///      stay offline until the day it is needed, and a copy of it alone moves nothing.
    function setBackup(address backup) external {
        address pqOwner = configs[msg.sender].pqOwner;
        if (pqOwner == address(0)) revert NotConfigured();
        if (
            backup != address(0)
                && (backup == pqOwner
                    || !_isContract(backup)
                    || ISafe(msg.sender).isOwner(backup)
                    || !_answersErc1271(backup))
        ) revert InvalidConfig();
        Recovery storage r = recoveries[msg.sender];
        r.backup = backup;
        unchecked {
            ++r.nonce;
        }
        if (r.readyAt != 0) {
            r.readyAt = 0;
            emit RecoveryCancelled(msg.sender);
        }
        emit BackupSet(msg.sender, backup);
    }

    /// @notice Starts replacing the PQOwner with the backup, with the backup's signature over
    ///         Recover(safe, nonce, deadline). Anyone can relay it.
    function initiateRecovery(address safe, uint256 deadline, bytes calldata backupSignature) external {
        Recovery storage r = recoveries[safe];
        address backup = r.backup;
        if (backup == address(0)) revert NotConfigured();
        if (_live(r.readyAt, configs[safe].delay)) revert AlreadyPending();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (IERC1271(backup).isValidSignature(recoverDigest(safe, deadline), backupSignature) != ERC1271_MAGIC) {
            revert InvalidSignature();
        }
        unchecked {
            ++r.nonce;
        }
        uint64 readyAt = uint64(block.timestamp) + configs[safe].delay;
        r.readyAt = readyAt;
        emit RecoveryInitiated(safe, backup, readyAt);
    }

    /// @notice Cancels a pending (or lapsed) recovery. msg.sender is the Safe, so this needs its full threshold.
    function cancelRecovery() external {
        Recovery storage r = recoveries[msg.sender];
        if (r.readyAt == 0) revert NotPending();
        r.readyAt = 0;
        emit RecoveryCancelled(msg.sender);
    }

    /// @notice Completes a recovery whose delay has passed, within `delay` after it, unless a migration is pending:
    ///         the backup takes the PQOwner's place among the owners and in this module's config, and the backup slot
    ///         is emptied.
    function executeRecovery(address safe) external {
        Recovery storage r = recoveries[safe];
        uint256 readyAt = r.readyAt;
        if (readyAt == 0) revert NotPending();
        if (block.timestamp < readyAt) revert TooEarly();
        Config storage c = configs[safe];
        if (block.timestamp > readyAt + c.delay) revert Lapsed();
        if (_live(c.readyAt, c.delay)) revert MigrationPending();
        address backup = r.backup;
        address lost = c.pqOwner;
        if (!_isContract(backup) || ISafe(safe).isOwner(backup)) revert InvalidConfig();
        address[] memory owners = ISafe(safe).getOwners();
        address prev = SENTINEL_OWNERS;
        uint256 i;
        while (i < owners.length && owners[i] != lost) {
            prev = owners[i];
            ++i;
        }
        if (i == owners.length) revert InvalidConfig();

        r.readyAt = 0;
        r.backup = address(0);
        c.pqOwner = backup;
        unchecked {
            ++c.nonce; // a start the backup key signed for the nonce before it took over does not count
        }
        emit RecoveryExecuted(safe, lost, backup);
        bool ok = ISafe(safe)
            .execTransactionFromModule(
                safe,
                0,
                abi.encodeWithSignature("swapOwner(address,address,address)", prev, lost, backup),
                ISafe.Operation.Call
            );
        if (!ok) revert ExecutionFailed();
    }

    /// @dev A migration or recovery ready at `readyAt` runs until `delay` after it; then it has lapsed.
    function _live(uint256 readyAt, uint256 delay) private view returns (bool) {
        return readyAt != 0 && block.timestamp <= readyAt + delay;
    }

    /// @dev A PQOwner signs Safe transactions through whichever ERC-1271 form the Safe calls: bytes32 from v1.5.0,
    ///      bytes up to v1.4.1. Both must answer, and refuse an empty signature. A backup is checked when it is named,
    ///      not on the day it takes over.
    function _answersErc1271(address account) private view returns (bool) {
        (bool ok, bytes memory answer) =
            account.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", bytes32(0), ""));
        if (!ok || answer.length != 32 || bytes4(answer) == ERC1271_MAGIC) return false;
        (ok, answer) = account.staticcall(abi.encodeWithSignature("isValidSignature(bytes,bytes)", "", ""));
        return ok && answer.length == 32 && bytes4(answer) != LEGACY_ERC1271_MAGIC;
    }

    /// @dev The PQOwner signs through ERC-1271, so it must be a contract; an EIP-7702 delegation (0xef0100 || address)
    ///      does not count, since an ECDSA key controls it.
    function _isContract(address account) private view returns (bool) {
        uint256 size;
        uint256 prefix;
        assembly ("memory-safe") {
            size := extcodesize(account)
            let scratch := mload(0x40)
            extcodecopy(account, scratch, 0, 3)
            prefix := shr(232, mload(scratch))
        }
        return size > 0 && prefix != 0xef0100;
    }

    function initiateDigest(address safe, uint256 deadline) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(INITIATE_TYPEHASH, safe, configs[safe].nonce, deadline)));
    }

    function recoverDigest(address safe, uint256 deadline) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(RECOVER_TYPEHASH, safe, recoveries[safe].nonce, deadline)));
    }
}
