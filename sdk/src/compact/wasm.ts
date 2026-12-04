// The WebAssembly build of tools/slh-dsa (the slh-dsa-wasm crate): the SLH-DSA-SHA2-128-24 signer split into
// parts. It imports nothing; inputs are copied into its memory, and each operation leaves its output, or an error
// message, in an output buffer. One instance per worker: an instance runs one operation at a time.

interface Exports {
  memory: WebAssembly.Memory;
  abi_version(): number;
  alloc_buffer(len: number): number;
  free_buffer(ptr: number, len: number): void;
  output_ptr(): number;
  output_len(): number;
  sign_plan(...args: number[]): number;
  fors_part(...args: number[]): number;
  xmss_part(...args: number[]): number;
  sign_finish(...args: number[]): number;
  cache_nodes(...args: number[]): number;
  keygen_finish(...args: number[]): number;
  cache_finish(...args: number[]): number;
  cache_check(...args: number[]): number;
  verify(...args: number[]): number;
}

/** The interface version this file speaks; the module reports its own through `abi_version`. */
export const ABI_VERSION = 2;

/** One instance of the signer module. Every method is synchronous and throws the module's error message. */
export class SignerWasm {
  readonly #exports: Exports;

  constructor(instance: WebAssembly.Instance) {
    const exports = instance.exports as unknown as Exports;
    const version = typeof exports.abi_version === 'function' ? exports.abi_version() : undefined;
    if (version !== ABI_VERSION) {
      throw new Error(`the signer module speaks interface ${version ?? 'unknown'}, this SDK needs ${ABI_VERSION}`);
    }
    this.#exports = exports;
  }

  static async instantiate(module: WebAssembly.Module): Promise<SignerWasm> {
    return new SignerWasm(await WebAssembly.instantiate(module, {}));
  }

  /** Plans a signature; the plan holds SK.seed. `rand` null signs deterministically. */
  plan(secretKey: Uint8Array, message: Uint8Array, rand: Uint8Array | null, cache: Uint8Array, split: number): Uint8Array {
    return this.#call(this.#exports.sign_plan, [secretKey, message, rand, cache], [split]);
  }

  /** FORS part `task` of a plan: one subtree of one FORS tree. */
  forsPart(plan: Uint8Array, task: number): Uint8Array {
    return this.#call(this.#exports.fors_part, [plan], [task]);
  }

  /** The XMSS part of a plan: the authentication path under the signing leaf. */
  xmssPart(plan: Uint8Array): Uint8Array {
    return this.#call(this.#exports.xmss_part, [plan]);
  }

  /** Assembles, checks and verifies the signature from the concatenated parts. */
  finish(
    secretKey: Uint8Array,
    message: Uint8Array,
    rand: Uint8Array | null,
    cache: Uint8Array,
    parts: Uint8Array,
    split: number,
    redundant: boolean,
  ): Uint8Array {
    return this.#call(this.#exports.sign_finish, [secretKey, message, rand, cache, parts], [split, redundant ? 1 : 0]);
  }

  /** Tree cache nodes `from..to` of the key with these seeds. */
  cacheNodes(pkSeed: Uint8Array, skSeed: Uint8Array, from: number, to: number): Uint8Array {
    return this.#call(this.#exports.cache_nodes, [pkSeed, skSeed], [from, to]);
  }

  /** Public key (32 bytes) || secret key (64) || tree cache (16 KiB) of a 48-byte seed, from its cache nodes. */
  keygenFinish(seed: Uint8Array, parts: Uint8Array): Uint8Array {
    return this.#call(this.#exports.keygen_finish, [seed, parts]);
  }

  /** The tree cache of a secret key from its nodes, checked against the key's public key. */
  cacheFinish(secretKey: Uint8Array, parts: Uint8Array): Uint8Array {
    return this.#call(this.#exports.cache_finish, [secretKey, parts]);
  }

  /** Throws unless the tree cache belongs to the public key. */
  checkCache(publicKey: Uint8Array, cache: Uint8Array): void {
    this.#call(this.#exports.cache_check, [publicKey, cache]);
  }

  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
    return this.#call(this.#exports.verify, [publicKey, message, signature])[0] === 1;
  }

  #call(operation: (...args: number[]) => number, inputs: (Uint8Array | null)[], numbers: number[] = []): Uint8Array {
    const { memory, alloc_buffer, free_buffer, output_ptr, output_len } = this.#exports;
    const buffers: [number, number][] = [];
    try {
      for (const bytes of inputs) {
        const len = bytes?.length ?? 0;
        const ptr = len > 0 ? alloc_buffer(len) >>> 0 : 0; // >>> 0: wasm32 pointers above 2 GiB come back negative
        if (len > 0 && ptr === 0) throw new Error('the signer module is out of memory');
        buffers.push([ptr, len]);
        if (bytes && len > 0) new Uint8Array(memory.buffer, ptr, len).set(bytes);
      }
      const status = operation(...buffers.flat(), ...numbers);
      const output = new Uint8Array(memory.buffer, output_ptr() >>> 0, output_len() >>> 0).slice();
      if (status !== 0) throw new Error(new TextDecoder().decode(output));
      return output;
    } finally {
      for (const [ptr, len] of buffers) if (len > 0) free_buffer(ptr, len);
    }
  }
}
