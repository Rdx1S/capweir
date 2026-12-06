// What a wallet page does with the SDK: start the compact signer, sign, verify. The test supplies the key.
import { type CompactSignerOptions, createCompactPQSigner, packSafeSignatures, pqOwnerDigest } from '@capweir/sdk';

type Hex = `0x${string}`;

export interface Signed {
  signature: Hex;
  valid: boolean;
  seconds: number;
  workers: number;
  /** Progress callbacks seen. */
  ticks: number;
  isolated: boolean;
  agent: string;
  /** The rest of the SDK came through the bundler too. */
  api: string[];
}

declare global {
  interface Window {
    sign(key: { secretKey: Hex; publicKey: Hex; cache: Hex; message: Hex }): Promise<Signed>;
    loaded: boolean;
  }
}

export function install(options: CompactSignerOptions): void {
  window.sign = async ({ secretKey, publicKey, cache, message }) => {
    const signer = createCompactPQSigner(options);
    try {
      const started = performance.now();
      let ticks = 0;
      const signature = await signer.sign(secretKey, message, { cache, deterministic: true, onProgress: () => ticks++ });
      return {
        signature,
        valid: await signer.verify(publicKey, message, signature),
        seconds: (performance.now() - started) / 1000,
        workers: signer.workers,
        ticks,
        isolated: self.crossOriginIsolated,
        agent: navigator.userAgent,
        api: [typeof packSafeSignatures, typeof pqOwnerDigest],
      };
    } finally {
      signer.close();
    }
  };
  window.loaded = true;
}
