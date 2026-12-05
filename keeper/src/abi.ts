import {
  AbiDecodingDataSizeTooSmallError,
  AbiDecodingZeroDataError,
  BaseError,
  ContractFunctionRevertedError,
  ContractFunctionZeroDataError,
  type Hex,
  HttpRequestError,
  TimeoutError,
  parseAbi,
  toEventSelector,
} from 'viem';

// The parts of the contracts the keeper uses, as human-readable ABIs so that the keeper runs without a Foundry
// build. test/abi.test.ts checks every item against the compiled artifacts.

export const pocketModuleAbi = parseAbi([
  'struct Pocket { address agent; uint96 cap; address token; uint32 period; uint64 windowStart; uint96 toppedUp; bool frozen; }',
  'function getPocket(address safe, bytes32 id) view returns (Pocket)',
  'function refillable(address safe, bytes32 id) view returns (uint256 amount)',
  'function refill(address safe, bytes32 id) returns (uint256 amount)',
  'function safeFrozen(address safe) view returns (bool)',
  'function freezeNonce(address safe) view returns (uint256)',
  'function freezeDigest(address safe, uint256 deadline) view returns (bytes32)',
  'function freezeBySig(address safe, address guardian, uint256 deadline, bytes signature)',
  'event PocketSet(address indexed safe, bytes32 indexed id, address indexed agent, address token, uint96 cap, uint32 period)',
  'event PocketRemoved(address indexed safe, bytes32 indexed id)',
  'event GuardianSet(address indexed safe, address indexed guardian, bool enabled)',
  'event Refilled(address indexed safe, bytes32 indexed id, address indexed agent, uint256 amount)',
  'event SafeFrozen(address indexed safe, address indexed by)',
  'event SafeUnfrozen(address indexed safe)',
  'event PocketFrozen(address indexed safe, bytes32 indexed id, address indexed by)',
  'event PocketUnfrozen(address indexed safe, bytes32 indexed id)',
  'error UnknownPocket()',
  'error Frozen()',
  'error NotAuthorized()',
  'error InvalidConfig()',
  'error SignatureExpired()',
  'error InvalidSignature()',
  'error TransferFailed()',
]);

export const escapeHatchAbi = parseAbi([
  'function configs(address safe) view returns (address pqOwner, uint32 delay, uint64 readyAt, uint64 nonce)',
  'function initiateDigest(address safe, uint256 deadline) view returns (bytes32)',
  'function initiate(address safe, uint256 deadline, bytes pqSignature)',
  'function recoveries(address safe) view returns (address backup, uint64 readyAt, uint64 nonce)',
  'function recoverDigest(address safe, uint256 deadline) view returns (bytes32)',
  'function initiateRecovery(address safe, uint256 deadline, bytes backupSignature)',
  'event Configured(address indexed safe, address indexed pqOwner, uint32 delay)',
  'event Initiated(address indexed safe, uint64 readyAt)',
  'event Cancelled(address indexed safe)',
  'event Executed(address indexed safe, address indexed pqOwner)',
  'event BackupSet(address indexed safe, address indexed backup)',
  'event RecoveryInitiated(address indexed safe, address indexed backup, uint64 readyAt)',
  'event RecoveryCancelled(address indexed safe)',
  'event RecoveryExecuted(address indexed safe, address indexed lostPqOwner, address indexed pqOwner)',
  'error InvalidConfig()',
  'error NotConfigured()',
  'error AlreadyPending()',
  'error NotPending()',
  'error TooEarly()',
  'error SignatureExpired()',
  'error InvalidSignature()',
  'error ExecutionFailed()',
]);

export const safeAbi = parseAbi([
  'function isModuleEnabled(address module) view returns (bool)',
  'function isOwner(address owner) view returns (bool)',
  'function getOwners() view returns (address[])',
  'function getThreshold() view returns (uint256)',
  'function getModulesPaginated(address start, uint256 pageSize) view returns (address[] array, address next)',
]);

/** Tokens such as MKR return their symbol as bytes32. */
export const bytes32SymbolAbi = parseAbi(['function symbol() view returns (bytes32)']);

/** PQGuard: the escape hatch it reads the PQOwner from. */
export const pqGuardAbi = parseAbi(['function escapeHatch() view returns (address)']);

/**
 * Safe events that change who or what controls a vault. Safe 1.4 indexes the address and Safe 1.3 does not; the
 * topic is the same, so the keeper decodes them by hand and handles both.
 */
export const SAFE_EVENTS = [
  'AddedOwner',
  'RemovedOwner',
  'ChangedThreshold',
  'EnabledModule',
  'DisabledModule',
  'ChangedGuard',
  'ChangedModuleGuard',
  'ChangedFallbackHandler',
] as const;
export type SafeEventName = (typeof SAFE_EVENTS)[number];

export const SAFE_EVENT_BY_TOPIC: ReadonlyMap<Hex, SafeEventName> = new Map(
  SAFE_EVENTS.map((name) => [toEventSelector(`${name}(${name === 'ChangedThreshold' ? 'uint256' : 'address'})`), name]),
);

const SAFE_ERRORS: Record<string, string> = {
  GS104: 'the module is not enabled on the Safe (GS104)',
};

/** The decoded revert reason of a failed call or simulation, or undefined when the error is not a revert. */
export function revertReason(err: unknown): string | undefined {
  if (!(err instanceof BaseError)) return undefined;
  const revert = err.walk((e) => e instanceof ContractFunctionRevertedError);
  if (!(revert instanceof ContractFunctionRevertedError)) return undefined;
  const name = revert.data?.errorName;
  if (name && name !== 'Error') return `${name}()`;
  const reason = revert.reason ?? 'reverted without a reason';
  return SAFE_ERRORS[reason] ?? reason;
}

/**
 * True when the contract itself refused the call (a revert, no data, data that does not decode): asking again gives
 * the same answer. False for transport failures (timeouts, HTTP errors, a node that lags), which are retried.
 */
export function isContractError(err: unknown): boolean {
  if (!(err instanceof BaseError)) return false;
  if (err.walk((e) => e instanceof HttpRequestError || e instanceof TimeoutError)) return false;
  const refused = err.walk(
    (e) =>
      e instanceof ContractFunctionRevertedError ||
      e instanceof ContractFunctionZeroDataError ||
      e instanceof AbiDecodingDataSizeTooSmallError ||
      e instanceof AbiDecodingZeroDataError,
  );
  return refused !== null || /execution reverted/i.test(err.message);
}

/** A one-line message for any error, without viem's multi-line details or a final period (callers add theirs). */
export function errorMessage(err: unknown): string {
  const message = err instanceof BaseError ? (revertReason(err) ?? err.shortMessage) : err instanceof Error ? err.message : String(err);
  return message.trim().replace(/\.+$/, '');
}
