import { type Address, type Hex, hashTypedData } from 'viem';

interface ModuleMessage {
  chainId: bigint | number;
  /** Address of the module contract (the EIP-712 verifying contract). */
  module: Address;
  safe: Address;
  nonce: bigint;
  deadline: bigint;
}

/** Mirrors `PocketModule.freezeDigest(safe, deadline)` for the current `freezeNonce(safe)`. */
export function freezeDigest({ chainId, module, safe, nonce, deadline }: ModuleMessage): Hex {
  return hashTypedData({
    domain: { name: 'PocketModule', version: '1', chainId: BigInt(chainId), verifyingContract: module },
    types: {
      Freeze: [
        { name: 'safe', type: 'address' },
        { name: 'nonce', type: 'uint256' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    primaryType: 'Freeze',
    message: { safe, nonce, deadline },
  });
}

/** Mirrors `EscapeHatchModule.initiateDigest(safe, deadline)` for the Safe's current config nonce. */
export function initiateDigest({ chainId, module, safe, nonce, deadline }: ModuleMessage): Hex {
  return hashTypedData({
    domain: { name: 'EscapeHatchModule', version: '1', chainId: BigInt(chainId), verifyingContract: module },
    types: {
      Initiate: [
        { name: 'safe', type: 'address' },
        { name: 'nonce', type: 'uint64' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    primaryType: 'Initiate',
    message: { safe, nonce, deadline },
  });
}

/** Mirrors `EscapeHatchModule.recoverDigest(safe, deadline)` for the Safe's current recovery nonce. The backup
 *  post-quantum key signs it (through its PQOwner's `digest`) to start replacing a lost PQOwner. */
export function recoverDigest({ chainId, module, safe, nonce, deadline }: ModuleMessage): Hex {
  return hashTypedData({
    domain: { name: 'EscapeHatchModule', version: '1', chainId: BigInt(chainId), verifyingContract: module },
    types: {
      Recover: [
        { name: 'safe', type: 'address' },
        { name: 'nonce', type: 'uint64' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    primaryType: 'Recover',
    message: { safe, nonce, deadline },
  });
}
