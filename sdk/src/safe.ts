import { type Address, type Hex, concatHex, numberToHex, pad, size } from 'viem';

/** One owner's approval of a Safe transaction. */
export type OwnerSignature =
  /** 65-byte r || s || v over the Safe transaction hash, v in {27, 28}. */
  | { signer: Address; kind: 'ecdsa'; data: Hex }
  /** ERC-1271 signature bytes for a contract owner, e.g. `signForPQOwner(...)` for a PQOwner. */
  | { signer: Address; kind: 'contract'; data: Hex };

export interface PackOptions {
  /**
   * Pack exactly this many signatures. The Safe checks only the first `threshold` entries, in owner order, so a
   * signature packed beyond them counts for nothing.
   */
  threshold?: number;
  /** A signer whose signature must be among those packed: the PQOwner of a vault with PQGuard. */
  required?: Address;
}

const byOwner = (a: OwnerSignature, b: OwnerSignature) => {
  const x = BigInt(a.signer);
  const y = BigInt(b.signer);
  return x < y ? -1 : x > y ? 1 : 0;
};

/**
 * Packs owner signatures the way `Safe.checkNSignatures` expects: sorted by owner address, one 65-byte static
 * entry per owner, and contract signatures appended as dynamic data. A contract entry is
 * r = owner address, s = offset of its dynamic data, v = 0; the dynamic data is length || bytes. With `threshold`,
 * exactly that many are packed: the `required` signer's, then the others in owner order.
 */
export function packSafeSignatures(signatures: readonly OwnerSignature[], options: PackOptions = {}): Hex {
  const { threshold, required } = options;
  let chosen = [...signatures];
  if (required !== undefined) {
    const theirs = chosen.filter((s) => BigInt(s.signer) === BigInt(required));
    if (theirs.length === 0) throw new Error(`no signature from the required signer ${required}`);
    chosen = [...theirs, ...chosen.filter((s) => !theirs.includes(s)).sort(byOwner)];
  }
  if (threshold !== undefined) {
    if (!Number.isInteger(threshold) || threshold < 1) throw new RangeError('the threshold must be a whole number from 1');
    if (chosen.length < threshold) throw new Error(`${chosen.length} signatures cannot meet a threshold of ${threshold}`);
    chosen = (required === undefined ? chosen.sort(byOwner) : chosen).slice(0, threshold);
  }
  const sorted = chosen.sort(byOwner);
  for (let i = 1; i < sorted.length; i++) {
    if (BigInt(sorted[i].signer) === BigInt(sorted[i - 1].signer)) throw new Error(`duplicate signer ${sorted[i].signer}`);
  }

  const staticParts: Hex[] = [];
  const dynamicParts: Hex[] = [];
  let dynamicOffset = 65 * sorted.length;
  for (const signature of sorted) {
    if (signature.kind === 'ecdsa') {
      if (size(signature.data) !== 65) throw new RangeError(`ECDSA signature of ${signature.signer} must be 65 bytes`);
      staticParts.push(signature.data);
      continue;
    }
    staticParts.push(
      concatHex([pad(signature.signer, { size: 32 }), numberToHex(dynamicOffset, { size: 32 }), '0x00']),
    );
    const chunk = concatHex([numberToHex(size(signature.data), { size: 32 }), signature.data]);
    dynamicParts.push(chunk);
    dynamicOffset += size(chunk);
  }
  return concatHex([...staticParts, ...dynamicParts]);
}
