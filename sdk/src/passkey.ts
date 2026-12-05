// A post-quantum root key kept in a passkey. The WebAuthn PRF extension (CTAP2 hmac-secret) gives 32 secret bytes
// per credential and input; HKDF turns them into the 48-byte SLH-DSA-SHA2-128-24 seed. Nothing secret is stored: the
// passkey derives the seed again, behind the user's biometric or PIN, whenever the key must sign, and only the
// public key and its tree cache (public too) are kept next to the vault. Browsers only (navigator.credentials).
//
// What protects the seed:
// - The PRF secret is symmetric, which quantum computers do not break, but it is only as private as the passkey.
//   Most platform passkeys (iCloud Keychain, Google Password Manager, password managers) are synced, so the secret
//   also lives with the sync provider, whose sync and recovery use classical public-key cryptography. Signing in
//   with a phone (hybrid transport) or a USB, NFC or BLE security key sends the PRF output over a channel keyed by
//   ECDH P-256, which a quantum attacker who recorded it could open later. `backupEligible` on the root key says
//   whether the passkey can be synced; `deviceBound: true` refuses such passkeys.
// - Each unlock hands the seed itself to the page's JavaScript, not a one-time approval. Any script that runs on the
//   page's origin, or on another origin the passkey's rpId covers, can ask for it behind the same prompt: cross-site
//   scripting, a third-party script, a subdomain. Unlock root keys on a dedicated signing origin with a strict
//   Content Security Policy, no third-party scripts, `frame-ancestors 'none'`, and an rpId no wider than that origin.
// - Keep an offline backup of the seed for a vault's root, as for any key.
//
// The derivation, for recovering the seed without a browser: PRF input "pq-vault root key v1", so the CTAP2
// hmac-secret salt is SHA-256("WebAuthn PRF" || 0x00 || input) = 5ddf75fc…9b9e13, with user verification;
// seed = HKDF-SHA256(ikm = the 32-byte output, salt = "pq-vault/passkey",
// info = "pq-vault/slh-dsa-sha2-128-24/seed/v1", 48 bytes).
import type { Hex } from 'viem';
import type { CompactPQSigner } from './compact/index.ts';

const utf8 = (text: string) => new TextEncoder().encode(text);
/** The PRF input: one fixed value, so one passkey yields one root key. The browser hashes it into the salt. */
const PRF_INPUT = utf8('pq-vault root key v1');
const HKDF_SALT = utf8('pq-vault/passkey');
const HKDF_INFO = utf8('pq-vault/slh-dsa-sha2-128-24/seed/v1');
const PRF_BYTES = 32;
const SEED_BYTES = 48;

/** Authenticator data flags, in its byte 32. */
const USER_VERIFIED = 0x04;
const BACKUP_ELIGIBLE = 0x08;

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
  /** The passkey can be synced to other devices, and its secret then lives with the sync provider too. */
  backupEligible: boolean;
}

export interface PasskeyOptions {
  /**
   * The relying party: the page's domain or a registrable suffix of it. Defaults to the page's hostname. A wider
   * rpId lets more origins use the passkey, and every one of them can unlock the root key.
   */
  rpId?: string;
}

export interface RegisterPasskeyOptions extends PasskeyOptions {
  /** Shown by the browser when the passkey is created, such as the product's name. */
  rpName: string;
  /** Shown to the user to tell passkeys apart, such as "Treasury root key". */
  userName: string;
  /**
   * Refuse a passkey that can be synced to other devices: the root key then stays on one authenticator, such as a
   * security key. Most platform passkeys are synced.
   */
  deviceBound?: boolean;
}

export interface CreatePasskeyRootKeyOptions extends RegisterPasskeyOptions {
  /**
   * Use a passkey made earlier with `registerPasskey`, for example on an earlier click: some browsers want a fresh
   * user gesture for each prompt. A failed `createPasskeyRootKey` reports the passkey it made as `credentialId`.
   */
  credentialId?: Hex;
  onProgress?: (done: number, total: number) => void;
}

export interface RecoverPasskeyRootKeyOptions extends PasskeyOptions {
  /** The root key's public key, such as the one the vault's PQOwner holds on chain. */
  publicKey: Hex;
  /** The passkey, when known; by default the user picks it among the site's passkeys. */
  credentialId?: Hex;
  onProgress?: (done: number, total: number) => void;
}

/** A passkey operation that failed. */
export class PasskeyError extends Error {
  /** The passkey this operation made and left in place, which `createPasskeyRootKey` can use on a retry. */
  readonly credentialId?: Hex;
  /** The authenticator lacks the PRF extension. */
  readonly unsupported: boolean;

  constructor(message: string, options: { credentialId?: Hex; unsupported?: boolean; cause?: unknown } = {}) {
    super(message, { cause: options.cause });
    this.name = 'PasskeyError';
    this.credentialId = options.credentialId;
    this.unsupported = options.unsupported ?? false;
  }
}

/** Creates a passkey that supports the PRF extension, and returns its credential id. */
export async function registerPasskey(options: RegisterPasskeyOptions): Promise<Hex> {
  const rpId = rpIdOf(options);
  const capabilities = await clientCapabilities();
  if (capabilities['extension:prf'] === false) {
    throw new PasskeyError('this browser does not support the PRF extension, so no passkey can hold a root key');
  }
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
  if (!credential) throw new PasskeyError('no passkey was created');
  const credentialId = toHex(new Uint8Array(credential.rawId));
  const prf = (credential.getClientExtensionResults() as { prf?: { enabled?: boolean } }).prf;
  const response = credential.response as AuthenticatorAttestationResponse & { getAuthenticatorData?(): ArrayBuffer };
  // Browsers without getAuthenticatorData leave these checks to the first unlock, which always has the flags.
  const flags = typeof response.getAuthenticatorData === 'function' ? flagsOf(response.getAuthenticatorData()) : undefined;
  const refused =
    prf?.enabled === false
      ? 'this authenticator does not support the PRF extension, so it cannot hold a root key'
      : flags !== undefined
        ? refusalFor(flags, options)
        : undefined;
  if (refused) {
    await forgetPasskey(rpId, credentialId);
    throw new PasskeyError(refused);
  }
  return credentialId;
}

/** Asks the passkey for its PRF output (the user confirms) and derives the 48-byte SLH-DSA seed from it. */
export async function passkeySeed(credentialId: Hex | undefined, options: PasskeyOptions = {}): Promise<Uint8Array> {
  return (await unlock(rpIdOf(options), credentialId)).seed;
}

/** The 48-byte SLH-DSA seed a 32-byte PRF output yields. */
export async function passkeySeedFromPrf(prf: Uint8Array): Promise<Uint8Array> {
  if (prf.length !== PRF_BYTES) throw new RangeError(`a PRF output has ${PRF_BYTES} bytes`);
  const secret = new Uint8Array(prf); // a copy of our own, which we wipe
  try {
    const key = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: HKDF_INFO },
      key,
      SEED_BYTES * 8,
    );
    return new Uint8Array(bits);
  } finally {
    secret.fill(0);
  }
}

/**
 * Creates a passkey and the root key it holds: about 16 s of key generation on a 10-core laptop, once. Returns only
 * public values; the secret key is dropped. The user confirms twice: to create the passkey, then to use it.
 */
export async function createPasskeyRootKey(
  signer: CompactPQSigner,
  options: CreatePasskeyRootKeyOptions,
): Promise<PasskeyRootKey> {
  const rpId = rpIdOf(options);
  const made = options.credentialId === undefined;
  const credentialId = options.credentialId ?? (await registerPasskey({ ...options, rpId }));
  let unlocked: Unlocked;
  try {
    unlocked = await unlock(rpId, credentialId);
  } catch (err) {
    if (err instanceof PasskeyError && err.unsupported) {
      if (made) await forgetPasskey(rpId, credentialId);
      throw err;
    }
    const reason = err instanceof Error ? err.message : String(err);
    throw new PasskeyError(`the passkey was not used: ${reason}`, { credentialId, cause: err });
  }
  const { seed, flags } = unlocked;
  try {
    const refused = refusalFor(flags, options);
    if (refused) {
      if (made) await forgetPasskey(rpId, credentialId);
      throw new PasskeyError(refused);
    }
    let keys: Awaited<ReturnType<CompactPQSigner['generateKeyPair']>>;
    try {
      keys = await signer.generateKeyPair(seed, { onProgress: quiet(options.onProgress) });
    } catch (err) {
      throw new PasskeyError(`the root key was not generated: ${message(err)}`, { credentialId, cause: err });
    }
    let publicKey: Uint8Array | undefined;
    try {
      publicKey = publicKeyBytes(keys.publicKey);
    } catch {
      // Malformed: refused below, with the passkey named.
    }
    if (!publicKey || !holds(seed, publicKey)) {
      throw new PasskeyError('the signer returned a key this passkey does not hold', { credentialId });
    }
    return {
      credentialId,
      rpId,
      publicKey: keys.publicKey,
      cache: keys.cache,
      backupEligible: (flags & BACKUP_ELIGIBLE) !== 0,
    };
  } finally {
    seed.fill(0);
  }
}

/**
 * The secret key of a passkey root key, for one signature: the passkey derives the seed (the user confirms), and
 * the secret key is the seed followed by PK.root. Throws when the passkey holds another key. Wipe the result after
 * signing. Check `key.publicKey` against the PQOwner's key on chain before trusting a stored copy.
 */
export async function unlockPasskeyRootKey(key: PasskeyRootKey): Promise<Uint8Array> {
  const publicKey = publicKeyBytes(key.publicKey);
  const { seed } = await unlock(key.rpId, key.credentialId);
  try {
    if (!holds(seed, publicKey)) throw new PasskeyError('this passkey does not hold this root key');
    const secretKey = new Uint8Array(64);
    secretKey.set(seed);
    secretKey.set(publicKey.subarray(16), SEED_BYTES);
    return secretKey;
  } finally {
    seed.fill(0);
  }
}

/**
 * Rebuilds a passkey root key from its public key, for when the stored credential id or tree cache is lost, such as
 * on a new device with a synced passkey: the user picks the passkey, and the tree cache is generated again (about
 * 16 s). Throws when the passkey holds another key.
 */
export async function recoverPasskeyRootKey(
  signer: CompactPQSigner,
  options: RecoverPasskeyRootKeyOptions,
): Promise<PasskeyRootKey> {
  const rpId = rpIdOf(options);
  const publicKey = publicKeyBytes(options.publicKey);
  const { seed, flags, credentialId } = await unlock(rpId, options.credentialId);
  try {
    if (!holds(seed, publicKey)) throw new PasskeyError('this passkey does not hold this root key');
    const keys = await signer.generateKeyPair(seed, { onProgress: quiet(options.onProgress) });
    if (keys.publicKey.toLowerCase() !== options.publicKey.toLowerCase()) {
      throw new PasskeyError('this passkey does not hold this root key');
    }
    return {
      credentialId,
      rpId,
      publicKey: keys.publicKey,
      cache: keys.cache,
      backupEligible: (flags & BACKUP_ELIGIBLE) !== 0,
    };
  } finally {
    seed.fill(0);
  }
}

interface Unlocked {
  seed: Uint8Array;
  flags: number;
  credentialId: Hex;
}

/** One assertion with the PRF extension: the seed it yields, the authenticator's flags and the passkey used. */
async function unlock(rpId: string, credentialId: Hex | undefined): Promise<Unlocked> {
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      rpId,
      // None: the user picks one of the site's passkeys, which all are discoverable.
      allowCredentials: credentialId === undefined ? [] : [{ type: 'public-key', id: fromHex(credentialId) }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: PRF_INPUT } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!assertion) throw new PasskeyError('the passkey gave no answer');
  // The PRF output first: whatever is refused below, the browser's copy of it is wiped.
  const first = (assertion.getClientExtensionResults() as { prf?: { results?: { first?: unknown } } }).prf?.results?.first;
  const prf = first === undefined ? undefined : prfBytes(first);
  try {
    const flags = flagsOf((assertion.response as AuthenticatorAssertionResponse).authenticatorData);
    if ((flags & USER_VERIFIED) === 0) throw new PasskeyError('the passkey did not verify the user');
    if (!prf) throw new PasskeyError('the passkey returned no PRF output: it cannot hold a root key', { unsupported: true });
    return { seed: await passkeySeedFromPrf(prf), flags, credentialId: toHex(new Uint8Array(assertion.rawId)) };
  } finally {
    prf?.fill(0);
  }
}

/**
 * The PRF output as 32 bytes of our own; the buffer it came in is wiped. Browsers return an ArrayBuffer; a typed array
 * or one from another realm (an iframe, a WebView bridge) is read through its buffer. Anything else, another length,
 * or all zeros is refused: an empty or constant input key would give every user the same public seed.
 */
function prfBytes(value: unknown): Uint8Array {
  const bytes = bufferBytes(value);
  try {
    if (bytes?.length !== PRF_BYTES) {
      throw new PasskeyError(`the passkey returned a malformed PRF output: expected ${PRF_BYTES} bytes`);
    }
    const copy = new Uint8Array(bytes);
    if (copy.every((byte) => byte === 0)) throw new PasskeyError('the passkey returned an all-zero PRF output');
    return copy;
  } finally {
    try {
      bytes?.fill(0);
    } catch {
      // A buffer we may not write to keeps its bytes.
    }
  }
}

/** ArrayBuffer's own byteLength getter: it accepts an ArrayBuffer of any realm, and nothing that only looks like one. */
const arrayBufferByteLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength')?.get as (this: unknown) => number;

/** The bytes of an ArrayBuffer or of a view into one, or undefined. */
function bufferBytes(value: unknown): Uint8Array | undefined {
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  try {
    const length = arrayBufferByteLength.call(value);
    return new Uint8Array(value as ArrayBuffer, 0, length);
  } catch {
    return undefined;
  }
}

/** A progress callback whose errors cannot stop key generation. */
function quiet(onProgress: ((done: number, total: number) => void) | undefined) {
  return onProgress === undefined
    ? undefined
    : (done: number, total: number) => {
        try {
          onProgress(done, total);
        } catch {
          // Progress is for display only.
        }
      };
}

const message = (err: unknown) => (err instanceof Error ? err.message : String(err));

/** Why a passkey with these flags cannot hold the root key, if it cannot. */
function refusalFor(flags: number, options: { deviceBound?: boolean }): string | undefined {
  if ((flags & USER_VERIFIED) === 0) return 'the authenticator did not verify the user';
  if (options.deviceBound && (flags & BACKUP_ELIGIBLE) !== 0) {
    return 'this passkey can be synced to other devices, and the root key must stay on one: use a security key';
  }
  return undefined;
}

/** The flags byte of authenticator data: rpIdHash (32 bytes), flags (1), signCount (4), ... */
function flagsOf(authenticatorData: ArrayBuffer | ArrayBufferView): number {
  const bytes = ArrayBuffer.isView(authenticatorData)
    ? new Uint8Array(authenticatorData.buffer, authenticatorData.byteOffset, authenticatorData.byteLength)
    : new Uint8Array(authenticatorData);
  if (bytes.length < 37) throw new PasskeyError('the passkey returned malformed authenticator data');
  return bytes[32];
}

/** The seed's PK.seed (its last 16 bytes) is the public key's first 16 bytes. */
function holds(seed: Uint8Array, publicKey: Uint8Array): boolean {
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= seed[32 + i] ^ publicKey[i];
  return diff === 0;
}

function publicKeyBytes(publicKey: Hex): Uint8Array {
  const bytes = fromHex(publicKey);
  if (bytes.length !== 32) throw new RangeError('the root key has no 32-byte public key');
  return bytes;
}

type Capabilities = Record<string, boolean | undefined>;

interface PublicKeyCredentialStatics {
  getClientCapabilities?(): Promise<Capabilities>;
  signalUnknownCredential?(options: { rpId: string; credentialId: string }): Promise<void>;
}

const credentialStatics = () =>
  (globalThis as { PublicKeyCredential?: PublicKeyCredentialStatics }).PublicKeyCredential;

async function clientCapabilities(): Promise<Capabilities> {
  try {
    return (await credentialStatics()?.getClientCapabilities?.()) ?? {};
  } catch {
    return {};
  }
}

/** Asks the passkey provider to drop a passkey we made but cannot use, where the browser offers that. */
async function forgetPasskey(rpId: string, credentialId: Hex): Promise<void> {
  try {
    await credentialStatics()?.signalUnknownCredential?.({ rpId, credentialId: base64url(fromHex(credentialId)) });
  } catch {
    // Best effort: the passkey stays, holding nothing.
  }
}

function rpIdOf(options: PasskeyOptions): string {
  return options.rpId ?? globalThis.location.hostname;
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

function base64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
