# slh-dsa: FIPS 205 signer for the vault root

A Rust implementation of SLH-DSA with the SHA2 instantiation for security category 1, for two parameter sets:

| Set | Standard | Key | Signature (10-core laptop) | Signature size |
|---|---|---|---|---|
| `sha2-128s` | FIPS 205 | instant | ~0.06 s | 7,856 bytes |
| `sha2-128-24` | NIST SP 800-230, initial public draft | ~4 s, once | ~0.9 s with the tree cache, ~5 s without | 3,856 bytes |

`sha2-128-24` allows at most 2^24 signatures per key. Its hypertree is a single XMSS tree of 2^22 leaves, the
same for every signature, and each signature also needs six FORS trees of 2^24 leaves. Building the XMSS tree is
about 1.2 billion SHA-256 compressions and the FORS trees about 0.3 billion, so the trees are built in parallel
and SHA-256 runs on the CPU's SHA instructions (the `sha2` crate's `asm` backend).

The SDK signs `sha2-128s` with noble-post-quantum, which does not support the w = 4 of `sha2-128-24`. This tool
fills that gap and produces the known-answer vectors of `SlhDsaSha2_128_24Verifier`. On `sha2-128s` it matches noble
byte for byte, checked by `sdk/scripts/gen-fixtures-128-24.ts`.

## Use

```sh
cargo build --release
B=target/release/slhdsa
$B keygen sha2-128-24 <48-byte seed hex> --cache key.cache   # {"publicKey": PK.seed || PK.root, "secretKey": ...}
$B sign   sha2-128-24 <secret key hex> <message hex> --cache key.cache   # hedged; add `det` for deterministic
$B verify sha2-128-24 <public key hex> <message hex> <signature hex>
$B cache  sha2-128-24 <secret key hex> key.cache            # rebuilds the cache of an existing key
```

Messages are signed in FIPS 205 pure mode with an empty context, as the on-chain verifiers expect. For a PQOwner,
sign `PQOwner.digest(hash)` (`pqOwnerDigest` in the SDK).

## Tree cache

Key generation builds the whole XMSS tree anyway, so `--cache` saves its nodes at height 12: 1,024 nodes, 16 KiB.
A signature then rebuilds only the 4,096-leaf subtree under its leaf and takes the rest of the authentication path
from the cache, which leaves the FORS trees as the only real work: about 0.9 s instead of 5 s, with byte-identical
signatures.

The cache holds no secret. Its nodes are hashes of WOTS+ public keys, the same kind of value every authentication
path reveals, so it can sit next to the public key or be shipped to a signing device. A cache is checked against
the public key whenever it is loaded: a corrupted file or another key's cache is refused.

## Safety checks

- Every signature is verified before it is printed. A fault or corrupted key material produces an error instead
  of a bad signature: a WOTS+ key that signed a wrong FORS root has signed two different messages, which exposes
  one-time key material.
- Nothing counts signatures. NIST does not approve the SP 800-230 sets for general-purpose use and leaves it to
  users to make sure a key never exceeds 2^24 signatures. A vault root that signs a few times a day stays far
  below that; keys that sign per payment must use `sha2-128s`.
- This is a research tool: secrets pass on the command line. Keep keys that guard funds on an offline machine.

## WebAssembly

The library compiles to `wasm32-unknown-unknown` unchanged; rayon then runs on the calling thread. In Node on the
same laptop, without SHA instructions:

| | Native (10 cores, SHA instructions) | WebAssembly (one thread) |
|---|---|---|
| SHA-256 compressions per second | ~300 M (all cores) | 8.1 M |
| Signature with the tree cache | 0.9 s | 38 s, byte-identical to native |
| Signature without the cache | 4.9 s | about 3.5 min (not run; same 5.4x ratio) |

The six FORS trees are independent, and so are their subtrees; a whole tree yields only 400 bytes (a secret leaf
and its authentication path). A browser build can therefore spread them over Web Workers with plain message
passing: no SharedArrayBuffer, so the host page needs no cross-origin isolation. With six workers that is ideally
6 to 7 s on this laptop, more on efficiency cores and phones (an estimate, not a measurement). Key generation
stays a one-time step, done natively or offline, with the 16 KiB cache shipped next to the public key.
