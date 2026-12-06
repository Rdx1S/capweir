// The compact post-quantum signer: SLH-DSA-SHA2-128-24 (NIST SP 800-230, initial public draft) in WebAssembly,
// spread over Web Workers in browsers and worker threads in Node. The module hashes eight inputs at a time with
// WebAssembly SIMD (Chrome 91, Firefox 89, Safari 16.4, Node.js 16.4 or newer).
//
// A signature is about 0.3 billion SHA-256 compressions, almost all in six FORS trees of 2^24 leaves. Each tree is
// built as 16 subtrees, so a signature is 96 independent tasks plus the path under its XMSS leaf. The module then
// recomputes the plan, refuses parts built from any other plan (each carries the plan's hash), checks the revealed
// leaves against their parts and verifies the result before returning it. Workers exchange plain messages: no
// SharedArrayBuffer, so the page needs no cross-origin isolation.
//
// At run time this file imports nothing from outside this folder, so a browser loads it as it is, without viem.
import type { Hex } from 'viem';
import { nodeProcess } from './node.ts';
import { IN_A_BUNDLE, type Job, WorkerPool, workersAt } from './pool.ts';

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
/** Each FORS tree is built as 2^SPLIT subtrees of 2^20 leaves, about 0.2 s each on one core. */
const SPLIT = 4;
const CACHE_NODES = 1024;
/** Tree cache nodes per key generation task: 16 subtrees of 4,096 WOTS+ keys, about 1.3 s on one core. */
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
  /** Number of workers, a whole number from 1. Defaults to the number of logical cores, at most 16. */
  workers?: number;
  /**
   * The signer module: compiled, as bytes, or where to load it from. A string is a URL, relative to the page; in
   * Node it may also be a file path, relative to the working directory. Defaults to wasm/slh-dsa-sha2-128-24.wasm
   * in this package, which a bundler that follows `new URL(..., import.meta.url)` ships as an asset.
   */
  wasm?: WebAssembly.Module | BufferSource | URL | string;
  /**
   * Where the worker's script is, written as for `wasm`. Defaults to the worker in this package, which a bundler
   * that follows `new Worker(new URL(..., import.meta.url))` builds as a chunk of its own. For one that does not,
   * such as esbuild, and for a bundle made for Node, build this package's `./worker` entry as a file of its own
   * and give its location here (and the module's in `wasm`, where the bundler does not ship that either). The
   * worker is handed the secret key: it is code you trust as you trust the page's own, from a place only you
   * write to. A script that is not the SDK's worker fails the operation, after 30 s if it never answers.
   */
  worker?: URL | string;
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
  /** False for a signature that does not verify, including one of the wrong length; throws for a malformed key or message. */
  verify(publicKey: Hex | Uint8Array, message: Hex | Uint8Array, signature: Hex | Uint8Array): Promise<boolean>;
  /** Stops the workers. Unfinished operations fail; later ones throw. */
  close(): void;
}

/** Creates the signer. Workers start on first use; in Node, idle workers do not keep the process alive. */
export function createCompactPQSigner(options: CompactSignerOptions = {}): CompactPQSigner {
  // Only what the caller set on `options` itself. A value found further up the prototype chain could have been put
  // there by other code on the page, and `worker` names the script that is handed the secret key.
  const own = <K extends keyof CompactSignerOptions>(key: K): CompactSignerOptions[K] =>
    Object.hasOwn(options, key) ? options[key] : undefined;
  const cores = globalThis.navigator?.hardwareConcurrency || 4;
  const workers = own('workers') ?? Math.min(16, cores);
  if (!Number.isInteger(workers) || workers < 1) {
    throw new RangeError(`workers must be a whole number from 1, got ${workers}`);
  }
  const [wasm, worker] = [own('wasm'), own('worker')];
  const pool = new WorkerPool(workers, () => loadModule(wasm), workersAt(worker === undefined ? undefined : locate(worker, 'worker')));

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
  const url =
    source === undefined ? new URL('../../wasm/slh-dsa-sha2-128-24.wasm', import.meta.url) : locate(source, 'wasm');
  // Where the caller named no location, a module that is not there is most likely a bundle that did not ship it.
  const hint = source === undefined ? `: ${IN_A_BUNDLE}` : '';
  if (url.protocol === 'file:' && nodeProcess) {
    const bytes = await nodeProcess
      .getBuiltinModule('node:fs/promises')
      .readFile(url)
      .catch((err: Error) => {
        throw hint ? new Error(`the signer module is not next to the SDK's code (${err.message})${hint}`) : err;
      });
    return WebAssembly.compile(bytes);
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error(`could not load the signer module from ${url}: HTTP ${response.status}${hint}`);
  return WebAssembly.compile(await response.arrayBuffer());
}

/**
 * Where a `wasm` or `worker` option points. In Node a string is a URL or else a file path, taken from the working
 * directory; on a page it is a URL, taken from where the page's links are taken from.
 */
function locate(source: URL | string, label: string): URL {
  if (source instanceof URL) return new URL(source.href); // a copy: what the caller does to its URL later moves nothing
  if (typeof source !== 'string' || source === '') throw new TypeError(`${label}: expected a URL or a string that is not empty`);
  if (nodeProcess) {
    if (/^(?:https?|file|data|blob):/i.test(source)) return new URL(source);
    const { resolve } = nodeProcess.getBuiltinModule('node:path');
    return nodeProcess.getBuiltinModule('node:url').pathToFileURL(resolve(source));
  }
  const base = globalThis.document?.baseURI ?? globalThis.location?.href;
  return base === undefined ? new URL(source) : new URL(source, base);
}

function toBytes(value: Hex | Uint8Array, length: number | undefined, label: string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof value === 'string') {
    if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(value)) throw new TypeError(`${label}: expected 0x-prefixed hex`);
    bytes = new Uint8Array((value.length - 2) / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(value.slice(2 + 2 * i, 4 + 2 * i), 16);
  } else if (value instanceof Uint8Array) {
    bytes = value.slice(); // a copy, so the caller can reuse its buffer while the workers run
  } else {
    // Not new Uint8Array(value): from a number it would make zeros, and a key from 48 zero bytes is anyone's.
    throw new TypeError(`${label}: expected 0x-prefixed hex or a Uint8Array`);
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
