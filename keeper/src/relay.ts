import { type Address, type Hex, getAddress, isAddress, isHex, size } from 'viem';

/** A guardian's EIP-712 signature over Freeze(safe, freezeNonce, deadline), for PocketModule.freezeBySig. */
export interface FreezeRequest {
  safe: Address;
  guardian: Address;
  deadline: bigint;
  signature: Hex;
}

/** The PQOwner's signature over Initiate(safe, nonce, deadline), for EscapeHatchModule.initiate. */
export interface InitiateRequest {
  safe: Address;
  deadline: bigint;
  signature: Hex;
}

/** The backup key's signature over Recover(safe, nonce, deadline), for EscapeHatchModule.initiateRecovery. */
export type RecoverRequest = InitiateRequest;

export type RelayResult =
  | { status: 'sent'; tx: Hex; gasUsed: bigint }
  /** Sent but not mined yet, even at raised fees; asking again reports on the same transaction. */
  | { status: 'pending'; tx: Hex }
  /** Nothing sent: the vault is already frozen, and a replayed freeze would only cost gas. */
  | { status: 'already-frozen' }
  /** Nothing sent: a migration (or, for a recovery, a recovery) is already pending. */
  | { status: 'already-pending'; readyAt: number }
  /** Nothing sent: the simulation reverted (bad signature, expired deadline, unknown guardian...). */
  | { status: 'rejected'; reason: string };

export class InputError extends Error {}

/** SLH-DSA signatures are 3,856 or 7,856 bytes; an ECDSA guardian's is 65. */
export const MAX_SIGNATURE_BYTES = 16 * 1024;

function body(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new InputError('expected a JSON object');
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) throw new InputError(`unexpected field "${key}" (expected: ${keys.join(', ')})`);
  }
  return value as Record<string, unknown>;
}

function addressField(raw: Record<string, unknown>, key: string): Address {
  const value = raw[key];
  if (typeof value !== 'string' || !isAddress(value, { strict: false })) throw new InputError(`${key} must be an address`);
  return getAddress(value);
}

function deadlineField(raw: Record<string, unknown>, key: string): bigint {
  const value = raw[key];
  const text = typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : value;
  if (typeof text !== 'string' || !/^\d{1,20}$/.test(text)) throw new InputError(`${key} must be a unix time in seconds`);
  return BigInt(text);
}

function signatureField(raw: Record<string, unknown>, key: string): Hex {
  const value = raw[key];
  if (typeof value !== 'string' || !isHex(value) || value.length % 2 !== 0 || value.length === 2) {
    throw new InputError(`${key} must be 0x-prefixed hex bytes`);
  }
  if (size(value) > MAX_SIGNATURE_BYTES) throw new InputError(`${key} is longer than ${MAX_SIGNATURE_BYTES} bytes`);
  return value.toLowerCase() as Hex;
}

export function parseFreezeRequest(value: unknown): FreezeRequest {
  const raw = body(value, ['safe', 'guardian', 'deadline', 'signature']);
  return {
    safe: addressField(raw, 'safe'),
    guardian: addressField(raw, 'guardian'),
    deadline: deadlineField(raw, 'deadline'),
    signature: signatureField(raw, 'signature'),
  };
}

export function parseInitiateRequest(value: unknown): InitiateRequest {
  const raw = body(value, ['safe', 'deadline', 'signature']);
  return {
    safe: addressField(raw, 'safe'),
    deadline: deadlineField(raw, 'deadline'),
    signature: signatureField(raw, 'signature'),
  };
}

/** Same fields as an escape-hatch start: the Safe, the deadline and the backup key's signature. */
export const parseRecoverRequest: (value: unknown) => RecoverRequest = parseInitiateRequest;
