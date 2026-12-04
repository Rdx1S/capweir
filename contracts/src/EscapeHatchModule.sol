// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ISafe} from "./interfaces/ISafe.sol";

/// @title EscapeHatchModule
/// @notice The way out of ECDSA. In the hybrid setup every Safe transaction needs the ECDSA owner AND the
///         post-quantum owner. When ECDSA can no longer be trusted, the post-quantum key alone starts a timelocked
///         migration; after `delay` anyone executes it, which removes every other owner and leaves the PQOwner as
///         the sole owner with threshold 1. The Safe address, balances and positions stay where they are.
///
///         Why the asymmetry is safe:
///         - A quantum attacker who derived the ECDSA key cannot start the migration (needs the PQ key) and cannot
///           cancel one (cancelling is a Safe transaction, so it needs both keys).
///         - A classical thief who copied the PQ key can start it, but the owner, who holds both keys, cancels it
///           during the delay and rotates the PQ key. Monitoring the `Initiated` event is part of the setup.
/// @dev A single deployment serves many Safes; each Safe enables it as a module and calls `configure`.
contract EscapeHatchModule is EIP712 {
    struct Config {
        address pqOwner;
        uint32 delay;
        uint64 readyAt; // 0 when no migration is pending
        uint64 nonce; // consumed by every initiation
    }

    uint32 public constant MIN_DELAY = 1 days;
    bytes32 public constant INITIATE_TYPEHASH = keccak256("Initiate(address safe,uint64 nonce,uint256 deadline)");
    address internal constant SENTINEL_OWNERS = address(0x1);
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    mapping(address safe => Config) public configs;

    event Configured(address indexed safe, address indexed pqOwner, uint32 delay);
    event Initiated(address indexed safe, uint64 readyAt);
    event Cancelled(address indexed safe);
    event Executed(address indexed safe, address indexed pqOwner);

    error InvalidConfig();
    error NotConfigured();
    error AlreadyPending();
    error NotPending();
    error TooEarly();
    error SignatureExpired();
    error InvalidSignature();
    error ExecutionFailed();

    constructor() EIP712("EscapeHatchModule", "1") {}

    /// @notice Sets the post-quantum owner and the delay. msg.sender is the Safe. Clears a pending migration.
    function configure(address pqOwner, uint32 delay) external {
        if (delay < MIN_DELAY || !_isContract(pqOwner) || !ISafe(msg.sender).isOwner(pqOwner)) revert InvalidConfig();
        Config storage c = configs[msg.sender];
        c.pqOwner = pqOwner;
        c.delay = delay;
        c.readyAt = 0;
        emit Configured(msg.sender, pqOwner, delay);
    }

    /// @notice Starts the migration with the PQOwner's signature over Initiate(safe, nonce, deadline).
    ///         Anyone can relay it: the post-quantum key does not need to send a transaction.
    function initiate(address safe, uint256 deadline, bytes calldata pqSignature) external {
        Config storage c = configs[safe];
        if (c.pqOwner == address(0)) revert NotConfigured();
        if (c.readyAt != 0) revert AlreadyPending();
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

    /// @notice Cancels a pending migration. msg.sender is the Safe, so this needs its full threshold.
    function cancel() external {
        Config storage c = configs[msg.sender];
        if (c.readyAt == 0) revert NotPending();
        c.readyAt = 0;
        emit Cancelled(msg.sender);
    }

    /// @notice Completes a migration whose delay has passed: every owner except the PQOwner is removed and the
    ///         threshold becomes 1.
    function execute(address safe) external {
        Config storage c = configs[safe];
        uint256 readyAt = c.readyAt;
        if (readyAt == 0) revert NotPending();
        if (block.timestamp < readyAt) revert TooEarly();
        c.readyAt = 0;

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
}
