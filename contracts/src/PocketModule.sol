// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {ISafe} from "./interfaces/ISafe.sol";

/// @title PocketModule
/// @notice Gives AI agents bounded budgets instead of keys. A pocket is a hot wallet (an agent's EOA, KMS key or
///         smart account) that the Safe tops up to at most `cap`, and by at most `cap` per window. The agent spends
///         from the pocket with any client (x402, plain transfers, DeFi), so the budget is enforced by the pocket
///         balance itself and needs no signature policy at the payment layer.
///
///         Authority is asymmetric:
///         - Configuring and unfreezing go through the Safe itself, i.e. its full threshold (ECDSA AND
///           post-quantum owner in the hybrid setup).
///         - Anyone may trigger a refill; the amount is fixed by the configuration and the pocket balance.
///         - Any guardian can freeze all of the Safe's pockets, directly or with a signature (EOA or ERC-1271,
///           e.g. a PQOwner). An agent can freeze its own pocket. Freezing only removes power, so one key is enough.
/// @dev A single deployment serves many Safes; each Safe enables it as a module.
contract PocketModule is EIP712 {
    struct Pocket {
        address agent; // hot wallet that receives top-ups and spends them
        uint96 cap; // maximum pocket balance, and maximum top-ups per window
        address token; // ERC-20 token, or address(0) for the native coin
        uint32 period; // window length in seconds
        uint64 windowStart; // start of the current window
        uint96 toppedUp; // amount topped up during the current window
        bool frozen;
    }

    bytes32 public constant FREEZE_TYPEHASH = keccak256("Freeze(address safe,uint256 nonce,uint256 deadline)");

    mapping(address safe => mapping(bytes32 id => Pocket)) internal _pockets;
    mapping(address safe => mapping(address guardian => bool)) public isGuardian;
    mapping(address safe => bool) public safeFrozen;
    /// @notice Bumped on every unfreeze, which invalidates outstanding freeze signatures.
    mapping(address safe => uint256) public freezeNonce;

    event PocketSet(
        address indexed safe, bytes32 indexed id, address indexed agent, address token, uint96 cap, uint32 period
    );
    event PocketRemoved(address indexed safe, bytes32 indexed id);
    event GuardianSet(address indexed safe, address indexed guardian, bool enabled);
    event Refilled(address indexed safe, bytes32 indexed id, address indexed agent, uint256 amount);
    event SafeFrozen(address indexed safe, address indexed by);
    event SafeUnfrozen(address indexed safe);
    event PocketFrozen(address indexed safe, bytes32 indexed id, address indexed by);
    event PocketUnfrozen(address indexed safe, bytes32 indexed id);

    error UnknownPocket();
    error Frozen();
    error NotAuthorized();
    error InvalidConfig();
    error SignatureExpired();
    error InvalidSignature();
    error TransferFailed();

    constructor() EIP712("PocketModule", "1") {}

    // ---------------------------------------------------------------------------------------------------------
    // Configuration: msg.sender is the Safe, so these run only with the Safe's full threshold.
    // ---------------------------------------------------------------------------------------------------------

    /// @notice Creates or replaces a pocket. Replacing resets the window; a frozen pocket stays frozen.
    function setPocket(bytes32 id, address agent, address token, uint96 cap, uint32 period) external {
        if (agent == address(0) || agent == msg.sender || cap == 0 || period == 0) revert InvalidConfig();
        if (token != address(0) && token.code.length == 0) revert InvalidConfig();
        Pocket storage p = _pockets[msg.sender][id];
        p.agent = agent;
        p.cap = cap;
        p.token = token;
        p.period = period;
        p.windowStart = 0;
        p.toppedUp = 0;
        emit PocketSet(msg.sender, id, agent, token, cap, period);
    }

    function removePocket(bytes32 id) external {
        if (_pockets[msg.sender][id].agent == address(0)) revert UnknownPocket();
        delete _pockets[msg.sender][id];
        emit PocketRemoved(msg.sender, id);
    }

    function setGuardian(address guardian, bool enabled) external {
        if (guardian == address(0)) revert InvalidConfig();
        isGuardian[msg.sender][guardian] = enabled;
        emit GuardianSet(msg.sender, guardian, enabled);
    }

    function unfreeze() external {
        safeFrozen[msg.sender] = false;
        unchecked {
            ++freezeNonce[msg.sender];
        }
        emit SafeUnfrozen(msg.sender);
    }

    function unfreezePocket(bytes32 id) external {
        Pocket storage p = _pockets[msg.sender][id];
        if (p.agent == address(0)) revert UnknownPocket();
        p.frozen = false;
        emit PocketUnfrozen(msg.sender, id);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Refill: permissionless.
    // ---------------------------------------------------------------------------------------------------------

    /// @notice Tops the pocket up toward `cap`, limited by what is left of this window's allowance.
    /// @return amount Amount moved from the Safe to the agent (0 when nothing is due; no state changes then).
    function refill(address safe, bytes32 id) external returns (uint256 amount) {
        Pocket storage p = _pockets[safe][id];
        if (p.agent == address(0)) revert UnknownPocket();
        if (p.frozen || safeFrozen[safe]) revert Frozen();

        bool newWindow;
        uint256 used;
        (amount, newWindow, used) = _quote(p);
        if (amount == 0) return 0;

        if (newWindow) p.windowStart = uint64(block.timestamp);
        p.toppedUp = uint96(used + amount); // used + amount <= cap < 2^96
        emit Refilled(safe, id, p.agent, amount);
        _transferFromSafe(safe, p.token, p.agent, amount);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Freezing: any single key may remove power.
    // ---------------------------------------------------------------------------------------------------------

    /// @notice Freezes every pocket of `safe`. Callable by the Safe or one of its guardians.
    function freeze(address safe) external {
        if (msg.sender != safe && !isGuardian[safe][msg.sender]) revert NotAuthorized();
        _freezeSafe(safe, msg.sender);
    }

    /// @notice Freezes every pocket of `safe` with a guardian's EIP-712 signature over
    ///         Freeze(safe, freezeNonce[safe], deadline). Works for EOAs and ERC-1271 guardians such as a PQOwner,
    ///         so a post-quantum key that cannot send transactions can still pull the brake through any relayer.
    function freezeBySig(address safe, address guardian, uint256 deadline, bytes calldata signature) external {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (!isGuardian[safe][guardian]) revert NotAuthorized();
        if (!SignatureChecker.isValidSignatureNow(guardian, freezeDigest(safe, deadline), signature)) {
            revert InvalidSignature();
        }
        _freezeSafe(safe, guardian);
    }

    /// @notice Freezes one pocket. Callable by the Safe, a guardian, or the pocket's own agent (self-quarantine).
    function freezePocket(address safe, bytes32 id) external {
        Pocket storage p = _pockets[safe][id];
        if (p.agent == address(0)) revert UnknownPocket();
        if (msg.sender != safe && msg.sender != p.agent && !isGuardian[safe][msg.sender]) revert NotAuthorized();
        p.frozen = true;
        emit PocketFrozen(safe, id, msg.sender);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------------------------------------------

    function freezeDigest(address safe, uint256 deadline) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(FREEZE_TYPEHASH, safe, freezeNonce[safe], deadline)));
    }

    function getPocket(address safe, bytes32 id) external view returns (Pocket memory) {
        return _pockets[safe][id];
    }

    /// @notice Amount a refill would move right now.
    function refillable(address safe, bytes32 id) external view returns (uint256 amount) {
        Pocket storage p = _pockets[safe][id];
        if (p.agent == address(0) || p.frozen || safeFrozen[safe]) return 0;
        (amount,,) = _quote(p);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------------------------------------------

    function _quote(Pocket storage p) private view returns (uint256 amount, bool newWindow, uint256 used) {
        newWindow = block.timestamp >= uint256(p.windowStart) + p.period;
        used = newWindow ? 0 : p.toppedUp;
        uint256 cap = p.cap;
        uint256 balance = p.token == address(0) ? p.agent.balance : IERC20(p.token).balanceOf(p.agent);
        if (balance >= cap || used >= cap) return (0, newWindow, used);
        amount = cap - balance;
        uint256 left = cap - used;
        if (amount > left) amount = left;
    }

    function _freezeSafe(address safe, address by) private {
        safeFrozen[safe] = true;
        emit SafeFrozen(safe, by);
    }

    function _transferFromSafe(address safe, address token, address to, uint256 amount) private {
        bool ok;
        if (token == address(0)) {
            ok = ISafe(safe).execTransactionFromModule(to, amount, "", ISafe.Operation.Call);
        } else {
            bytes memory ret;
            (ok, ret) = ISafe(safe)
                .execTransactionFromModuleReturnData(
                    token, 0, abi.encodeCall(IERC20.transfer, (to, amount)), ISafe.Operation.Call
                );
            // Tokens that return nothing are accepted, as in SafeERC20; a returned value must be true.
            if (ok && ret.length != 0) ok = ret.length == 32 && abi.decode(ret, (bool));
        }
        if (!ok) revert TransferFailed();
    }
}
