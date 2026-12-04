import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { type Address, type Hex, bytesToHex, encodeAbiParameters, hexToBytes, keccak256, toBytes } from 'viem';

/** NIST FIPS 205 parameter set used for root keys. Matches `SlhDsaSha2_128sVerifier`. */
export const PQ_SCHEME = 'SLH-DSA-SHA2-128s';
export const PQ_PUBLIC_KEY_BYTES = 32;
export const PQ_SECRET_KEY_BYTES = 64;
export const PQ_SIGNATURE_BYTES = 7856;
export const PQ_SEED_BYTES = 48;

export interface PQKeyPair {
  /** PK.seed || PK.root: the value a PQOwner contract stores. */
  publicKey: Hex;
  /** SK.seed || SK.prf || PK.seed || PK.root. Keep it offline. */
  secretKey: Hex;
}

export interface SignOptions {
  /**
   * Deterministic signing (opt_rand = PK.seed). Off by default: hedged signing with fresh randomness,
   * which FIPS 205 recommends against fault and side-channel attacks. Tests use deterministic mode.
   */
  deterministic?: boolean;
}

function toFixedBytes(value: Hex | Uint8Array, length: number, label: string): Uint8Array {
  const out = typeof value === 'string' ? hexToBytes(value) : value;
  if (out.length !== length) throw new RangeError(`${label}: expected ${length} bytes, got ${out.length}`);
  return out;
}

/** Generates an SLH-DSA-SHA2-128s key pair; deterministic when a 48-byte seed is given. */
export function generatePQKeyPair(seed?: Hex | Uint8Array): PQKeyPair {
  const keys = slh_dsa_sha2_128s.keygen(seed === undefined ? undefined : toFixedBytes(seed, PQ_SEED_BYTES, 'seed'));
  return { publicKey: bytesToHex(keys.publicKey), secretKey: bytesToHex(keys.secretKey) };
}

/** Signs a 32-byte message in FIPS 205 pure mode with an empty context, as the on-chain verifier expects. */
export function signPQ(secretKey: Hex, message: Hex, opts: SignOptions = {}): Hex {
  const signature = slh_dsa_sha2_128s.sign(
    toFixedBytes(message, 32, 'message'),
    toFixedBytes(secretKey, PQ_SECRET_KEY_BYTES, 'secretKey'),
    opts.deterministic ? { extraEntropy: false } : undefined,
  );
  return bytesToHex(signature);
}

export function verifyPQ(publicKey: Hex, message: Hex, signature: Hex): boolean {
  return slh_dsa_sha2_128s.verify(
    hexToBytes(signature),
    toFixedBytes(message, 32, 'message'),
    toFixedBytes(publicKey, PQ_PUBLIC_KEY_BYTES, 'publicKey'),
  );
}

/** keccak256("PQOwner.v1"), mirrors `PQOwner.DOMAIN_TAG`. */
export const PQ_OWNER_DOMAIN_TAG: Hex = keccak256(toBytes('PQOwner.v1'));

export interface PQOwnerTarget {
  chainId: bigint | number;
  /** Address of the PQOwner contract that will validate the signature. */
  pqOwner: Address;
  /** The hash being approved: a Safe transaction hash, an EIP-712 digest, ... */
  hash: Hex;
}

/** Mirrors `PQOwner.digest(hash)`: keccak256(abi.encode(DOMAIN_TAG, chainId, pqOwner, hash)). */
export function pqOwnerDigest({ chainId, pqOwner, hash }: PQOwnerTarget): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }, { type: 'bytes32' }],
      [PQ_OWNER_DOMAIN_TAG, BigInt(chainId), pqOwner, hash],
    ),
  );
}

/** Produces the ERC-1271 signature bytes a PQOwner accepts for `hash`. */
export function signForPQOwner(secretKey: Hex, target: PQOwnerTarget, opts: SignOptions = {}): Hex {
  return signPQ(secretKey, pqOwnerDigest(target), opts);
}
