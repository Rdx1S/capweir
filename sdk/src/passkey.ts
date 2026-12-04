// A post-quantum root key kept in a passkey. The WebAuthn PRF extension (CTAP2 hmac-secret) gives 32 secret bytes
// per credential and salt; HKDF turns them into the 48-byte SLH-DSA-SHA2-128-24 seed. Nothing secret is stored: the
// passkey derives the seed again, behind the user's biometric or PIN, whenever the key must sign, and only the
// public key and its tree cache (public too) are kept next to the vault. Browsers only (navigator.credentials).
//
// The seed is as safe as the passkey's PRF secret, a symmetric key, which quantum computers do not break. A synced
// passkey shares it with the sync provider. The PRF output crosses the transport to a roaming authenticator (USB,
// NFC, BLE) under an ECDH P-256 key, which a quantum attacker who recorded the exchange could break; a platform
// authenticator keeps it on the device. Keep an offline backup of the seed for a vault's root, as for any key.
import type { Hex } from 'viem';
import type { CompactPQSigner } from './compact/index.ts';

/** The PRF input: one fixed value, so one passkey yields one root key. The browser hashes it into the salt. */
const PRF_INPUT = new TextEncoder().encode('pq-vault root key v1');
const HKDF_SALT = new TextEncoder().encode('pq-vault/passkey');
const HKDF_INFO = new TextEncoder().encode('pq-vault/slh-dsa-sha2-128-24/seed/v1');

/** A root key held by a passkey: everything here is public. */
export interface PasskeyRootKey {
  /** The passkey's credential id. */
  credentialId: Hex;
  /** The WebAuthn relying party the passkey belongs to: the site's domain. */
  rpId: string;
  /** PK.seed || PK.root: what the vault's PQOwner stores. */
  publicKey: Hex;
  /** The key's tree cache, which every signature needs. */
  cache: Hex;
}

export interface PasskeyOptions {
  /** The relying party: the page's domain or a registrable suffix of it. Defaults to the page's hostname. */
  rpId?: string;
}

export interface RegisterPasskeyOptions extends PasskeyOptions {
  /** Shown by the browser when the passkey is created, such as the product's name. */
  rpName: string;
  /** Shown to the user to tell passkeys apart, such as "Treasury root key". */
  userName: string;
}

/** Creates a passkey that supports the PRF extension, and returns its credential id. */
export async function registerPasskey(options: RegisterPasskeyOptions): Promise<Hex> {
  const rpId = options.rpId ?? globalThis.location.hostname;
  const credential = (await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: options.rpName },
      user: { id: random(16), name: options.userName, displayName: options.userName },
      challenge: random(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      extensions: { prf: {} } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error('no passkey was created');
  const prf = (credential.getClientExtensionResults() as { prf?: { enabled?: boolean } }).prf;
  if (prf?.enabled !== true) {
    throw new Error('this authenticator does not support the PRF extension, so it cannot hold a root key');
  }
  return toHex(new Uint8Array(credential.rawId));
}

/** Asks the passkey for its PRF output (the user confirms) and derives the 48-byte SLH-DSA seed from it. */
export async function passkeySeed(credentialId: Hex, options: PasskeyOptions = {}): Promise<Uint8Array> {
  const rpId = options.rpId ?? globalThis.location.hostname;
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      rpId,
      allowCredentials: [{ type: 'public-key', id: fromHex(credentialId) }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: PRF_INPUT } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!assertion) throw new Error('the passkey gave no answer');
  const results = (assertion.getClientExtensionResults() as { prf?: { results?: { first?: BufferSource } } }).prf
    ?.results;
  if (!results?.first) throw new Error('the passkey returned no PRF output');
  const first = results.first;
  const secret =
    first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  const key = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  secret.fill(0);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: HKDF_INFO }, key, 384);
  return new Uint8Array(bits);
}

/**
 * Creates a passkey and the root key it holds: about 16 s of key generation on a 10-core laptop, once. Returns
 * only public values; the secret key is dropped.
 */
export async function createPasskeyRootKey(
  signer: CompactPQSigner,
  options: RegisterPasskeyOptions & { onProgress?: (done: number, total: number) => void },
): Promise<PasskeyRootKey> {
  const rpId = options.rpId ?? globalThis.location.hostname;
  const credentialId = await registerPasskey({ ...options, rpId });
  const seed = await passkeySeed(credentialId, { rpId });
  try {
    const keys = await signer.generateKeyPair(seed, { onProgress: options.onProgress });
    return { credentialId, rpId, publicKey: keys.publicKey, cache: keys.cache };
  } finally {
    seed.fill(0);
  }
}

/**
 * The secret key of a passkey root key, for one signature: the passkey derives the seed (the user confirms), and
 * the secret key is the seed followed by PK.root. Throws when the passkey holds another key. Wipe the result after
 * signing.
 */
export async function unlockPasskeyRootKey(key: PasskeyRootKey): Promise<Uint8Array> {
  const seed = await passkeySeed(key.credentialId, { rpId: key.rpId });
  const publicKey = fromHex(key.publicKey);
  if (publicKey.length !== 32) throw new RangeError('the root key has no 32-byte public key');
  if (!seed.subarray(32, 48).every((byte, i) => byte === publicKey[i])) {
    seed.fill(0);
    throw new Error('this passkey does not hold this root key');
  }
  const secretKey = new Uint8Array(64);
  secretKey.set(seed);
  secretKey.set(publicKey.subarray(16), 48);
  seed.fill(0);
  return secretKey;
}

function random(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length));
}

function toHex(bytes: Uint8Array): Hex {
  let hex = '0x';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex as Hex;
}

function fromHex(hex: Hex): Uint8Array<ArrayBuffer> {
  if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new TypeError('expected 0x-prefixed hex');
  return Uint8Array.from({ length: (hex.length - 2) / 2 }, (_, i) => Number.parseInt(hex.slice(2 + 2 * i, 4 + 2 * i), 16));
}
