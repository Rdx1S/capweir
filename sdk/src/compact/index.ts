// The compact post-quantum signer: SLH-DSA-SHA2-128-24 (NIST SP 800-230, initial public draft) in WebAssembly,
// spread over Web Workers in browsers and worker threads in Node.
//
// A signature is about 0.3 billion SHA-256 compressions, almost all in six FORS trees of 2^24 leaves. Each tree is
// built as 16 subtrees, so a signature is 96 independent tasks plus the path under its XMSS leaf; the module
// assembles the parts, checks that every one belongs to this signature, and verifies the result before returning
// it. Workers exchange plain messages: no SharedArrayBuffer, so the page needs no cross-origin isolation.
//
// This file imports nothing at run time, so it loads as it is in a browser, without viem.
import type { Hex } from 'viem';
import { type Job, WorkerPool } from './pool.ts';

/** The compact parameter set. Its on-chain verifier is `SlhDsaSha2_128_24Verifier` (~150k gas). */
export const COMPACT_PQ_SCHEME = 'SLH-DSA-SHA2-128-24';
export const COMPACT_PQ_PUBLIC_KEY_BYTES = 32;
export const COMPACT_PQ_SECRET_KEY_BYTES = 64;
export const COMPACT_PQ_SEED_BYTES = 48;
export const COMPACT_PQ_SIGNATURE_BYTES = 3856;
/** The key's tree cache: 1,024 public XMSS nodes. */
export const COMPACT_PQ_CACHE_BYTES = 16384;
/** SP 800-230 allows a key at most 2^24 signatures. Nothing here counts them: that is the signer's operator's job. */
export const COMPACT_PQ_MAX_SIGNATURES = 2 ** 24;

const FORS_TREES = 6;
/** Each FORS tree is built as 2^SPLIT subtrees of 2^20 leaves, about 0.4 s each on one core. */
const SPLIT = 4;
const CACHE_NODES = 1024;
/** Tree cache nodes per key generation task: 16 subtrees of 4,096 WOTS+ keys, about 2.4 s on one core. */
const NODES_PER_TASK = 16;

export interface CompactPQKeyPair {
  /** PK.seed || PK.root: what a PQOwner using the compact verifier stores. */
  publicKey: Hex;
  /** SK.seed || SK.prf || PK.seed || PK.root. Keep it offline. */
  secretKey: Hex;
  /** The key's tree cache. Public, like the public key; every signature needs it. */
  cache: Hex;
}

/** Called as parts finish: `done` of `total`, with `done === total` once the result is ready. */
export type Progress = (done: number, total: number) => void;

export interface CompactTaskOptions {
  onProgress?: Progress;
  /** Aborting drops the tasks that have not started; the operation then rejects with the signal's reason. */
  signal?: AbortSignal;
}

export interface CompactSignOptions extends CompactTaskOptions {
  /** The key's tree cache, from `generateKeyPair` or `buildCache`. It is checked against the key first. */
  cache: Hex | Uint8Array;
  /** Deterministic signing (opt_rand = PK.seed). Off by default: hedged signing with fresh randomness. */
  deterministic?: boolean;
  /**
   * Builds every FORS tree twice, on two different workers where possible, and signs only if both agree: twice
   * the time. Verifying the signature, which always happens, cannot catch a fault inside a FORS tree (see
   * tools/slh-dsa/README.md); this can.
   */
  redundant?: boolean;
}

export interface CompactSignerOptions {
  /** Number of workers. Defaults to the number of logical cores, at most 16. */
  workers?: number;
  /**
   * The signer module: compiled, as bytes, or where to load it from. Defaults to sdk/wasm/slh-dsa-sha2-128-24.wasm,
   * which bundlers that understand `new URL(..., import.meta.url)` (Vite, webpack 5, esbuild with a plugin) ship
   * as an asset.
   */
  wasm?: WebAssembly.Module | BufferSource | URL | string;
}

export interface CompactPQSigner {
  readonly workers: number;
  /** A key pair and its tree cache; deterministic for a 48-byte seed. About 1.2 billion compressions. */
  generateKeyPair(seed?: Hex | Uint8Array, options?: CompactTaskOptions): Promise<CompactPQKeyPair>;
  /** Rebuilds the tree cache of a secret key, at the cost of a key generation. */
  buildCache(secretKey: Hex | Uint8Array, options?: CompactTaskOptions): Promise<Hex>;
  /**
   * Signs a 32-byte message in FIPS 205 pure mode with an empty context, as the on-chain verifier expects. For a
   * PQOwner, sign `pqOwnerDigest(...)`.
   */
  sign(secretKey: Hex | Uint8Array, message: Hex | Uint8Array, options: CompactSignOptions): Promise<Hex>;
  verify(publicKey: Hex | Uint8Array, message: Hex | Uint8Array, signature: Hex | Uint8Array): Promise<boolean>;
  /** Stops the workers. Unfinished operations fail; later ones throw. */
  close(): void;
}

/** Creates the signer. Workers start on first use; in Node, idle workers do not keep the process alive. */
export function createCompactPQSigner(options: CompactSignerOptions = {}): CompactPQSigner {
  const cores = globalThis.navigator?.hardwareConcurrency || 4;
  const workers = Math.max(1, Math.floor(options.workers ?? Math.min(16, cores)));
  const pool = new WorkerPool(workers, () => loadModule(options.wasm));

  const cacheParts = async (
    job: Job,
    pkSeed: Uint8Array,
    skSeed: Uint8Array,
    onProgress: Progress | undefined,
  ): Promise<Uint8Array> => {
    const tasks = CACHE_NODES / NODES_PER_TASK;
    let done = 0;
    const parts = await Promise.all(
      Array.from({ length: tasks }, (_, i) =>
        job.submit('nodes', [pkSeed, skSeed, i * NODES_PER_TASK, (i + 1) * NODES_PER_TASK]).done.then((part) => {
          onProgress?.(++done, tasks + 1);
          return part;
        }),
      ),
    );
    return concat(parts);
  };

  return {
    workers,

    async generateKeyPair(seed, { onProgress, signal } = {}) {
      const bytes = seed === undefined ? randomBytes(COMPACT_PQ_SEED_BYTES) : toBytes(seed, COMPACT_PQ_SEED_BYTES, 'seed');
      return pool.within(signal, async (job) => {
        const parts = await cacheParts(job, bytes.slice(32, 48), bytes.slice(0, 16), onProgress);
        const out = await job.submit('keygen', [bytes, parts]).done;
        onProgress?.(CACHE_NODES / NODES_PER_TASK + 1, CACHE_NODES / NODES_PER_TASK + 1);
        return { publicKey: toHex(out.subarray(0, 32)), secretKey: toHex(out.subarray(32, 96)), cache: toHex(out.subarray(96)) };
      });
    },

    async buildCache(secretKey, { onProgress, signal } = {}) {
      const sk = toBytes(secretKey, COMPACT_PQ_SECRET_KEY_BYTES, 'secretKey');
      return pool.within(signal, async (job) => {
        const parts = await cacheParts(job, sk.slice(32, 48), sk.slice(0, 16), onProgress);
        const cache = await job.submit('cache', [sk, parts]).done;
        onProgress?.(CACHE_NODES / NODES_PER_TASK + 1, CACHE_NODES / NODES_PER_TASK + 1);
        return toHex(cache);
      });
    },

    async sign(secretKey, message, { cache, deterministic = false, redundant = false, onProgress, signal }) {
      const sk = toBytes(secretKey, COMPACT_PQ_SECRET_KEY_BYTES, 'secretKey');
      const msg = toBytes(message, 32, 'message');
      const tree = toBytes(cache, COMPACT_PQ_CACHE_BYTES, 'cache');
      const rand = deterministic ? null : randomBytes(16);
      return pool.within(signal, async (job) => {
        // The plan checks the cache against the key before any tree is built.
        const plan = await job.submit('plan', [sk, msg, rand, tree, SPLIT]).done;
        const tasks = FORS_TREES << SPLIT;
        const total = tasks * (redundant ? 2 : 1) + 2;
        let done = 0;
        const tick = (part: Uint8Array) => {
          onProgress?.(++done, total);
          return part;
        };
        const xmss = job.submit('xmss', [plan]);
        const fors = Array.from({ length: tasks }, (_, task) => job.submit('fors', [plan, task]));
        const copies = redundant ? fors.map((first, task) => job.submit('fors', [plan, task], first)) : [];
        const parts = await Promise.all([xmss, ...fors, ...copies].map((part) => part.done.then(tick)));
        const signature = await job.submit('finish', [sk, msg, rand, tree, concat(parts), SPLIT, redundant]).done;
        onProgress?.(total, total);
        return toHex(signature);
      });
    },

    async verify(publicKey, message, signature) {
      const pk = toBytes(publicKey, COMPACT_PQ_PUBLIC_KEY_BYTES, 'publicKey');
      const msg = toBytes(message, 32, 'message');
      const sig = toBytes(signature, undefined, 'signature');
      if (sig.length !== COMPACT_PQ_SIGNATURE_BYTES) return false;
      return pool.within(undefined, async (job) => (await job.submit('verify', [pk, msg, sig]).done)[0] === 1);
    },

    close: () => pool.close(),
  };
}

async function loadModule(source: CompactSignerOptions['wasm']): Promise<WebAssembly.Module> {
  if (source instanceof WebAssembly.Module) return source;
  if (source instanceof ArrayBuffer || ArrayBuffer.isView(source)) return WebAssembly.compile(source);
  // A string is resolved like a link on the page (in Node, against this file).
  const url =
    source === undefined
      ? new URL('../../wasm/slh-dsa-sha2-128-24.wasm', import.meta.url)
      : new URL(source, globalThis.location?.href ?? import.meta.url);
  if (url.protocol === 'file:') {
    const { readFile } = await import('node:fs/promises');
    return WebAssembly.compile(await readFile(url));
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error(`could not load the signer module from ${url}: HTTP ${response.status}`);
  return WebAssembly.compile(await response.arrayBuffer());
}

function toBytes(value: Hex | Uint8Array, length: number | undefined, label: string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof value === 'string') {
    if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(value)) throw new TypeError(`${label}: expected 0x-prefixed hex`);
    bytes = new Uint8Array((value.length - 2) / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(value.slice(2 + 2 * i, 4 + 2 * i), 16);
  } else {
    bytes = new Uint8Array(value); // a copy, so the caller can reuse its buffer while the workers run
  }
  if (length !== undefined && bytes.length !== length) {
    throw new RangeError(`${label}: expected ${length} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function toHex(bytes: Uint8Array): Hex {
  let hex = '0x';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex as Hex;
}

function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}
