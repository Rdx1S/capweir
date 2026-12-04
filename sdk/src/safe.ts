import { type Address, type Hex, concatHex, numberToHex, pad, size } from 'viem';

/** One owner's approval of a Safe transaction. */
export type OwnerSignature =
  /** 65-byte r || s || v over the Safe transaction hash, v in {27, 28}. */
  | { signer: Address; kind: 'ecdsa'; data: Hex }
  /** ERC-1271 signature bytes for a contract owner, e.g. `signForPQOwner(...)` for a PQOwner. */
  | { signer: Address; kind: 'contract'; data: Hex };

/**
 * Packs owner signatures the way `Safe.checkNSignatures` expects: sorted by owner address, one 65-byte static
 * entry per owner, and contract signatures appended as dynamic data. A contract entry is
 * r = owner address, s = offset of its dynamic data, v = 0; the dynamic data is length || bytes.
 */
export function packSafeSignatures(signatures: readonly OwnerSignature[]): Hex {
  const sorted = [...signatures].sort((a, b) => {
    const x = BigInt(a.signer);
    const y = BigInt(b.signer);
    return x < y ? -1 : x > y ? 1 : 0;
  });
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
