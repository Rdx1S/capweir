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

The SDK signs `sha2-128s` with noble-post-quantum, which does not support the w = 4 of `sha2-128-24`. This crate
fills that gap: natively, and compiled to WebAssembly for the SDK (see [WebAssembly](#webassembly)). It also
produces the known-answer vectors of `SlhDsaSha2_128_24Verifier`. On `sha2-128s` it matches noble
byte for byte, checked by `sdk/scripts/gen-fixtures-128-24.ts`.

## Use

```sh
cargo build --release
B=target/release/slhdsa
$B keygen sha2-128-24 <48-byte seed hex> --cache key.cache   # {"publicKey": PK.seed || PK.root, "secretKey": ...}
$B sign   sha2-128-24 <secret key hex> <message hex> --cache key.cache   # hedged; add `det` for deterministic
$B sign   sha2-128-24 <secret key hex> <message hex> --cache key.cache --redundant   # FORS trees built twice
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

- Every signature is verified before it is printed. Its plan (R, the leaves and the digest behind them) is computed
  twice, once for the parts and once to assemble them; every part carries a hash of the plan it was built from; each
  revealed FORS leaf must climb through its part's path to the root that part reports; and the levels above the
  subtrees are built twice. A fault in the hypertree, the digest, the plan or the assembly, and key material that
  does not match its public key, therefore produce an error instead of a signature.
- Verification cannot catch a fault inside a FORS tree. A wrong node changes the FORS public key that the
  signature itself yields; the WOTS+ key signs that value, and the signature verifies. The harm comes later, when
  the same leaf signs again with the correct FORS key: its one-time WOTS+ key has then signed two different
  values, which leaks key material that helps forge (the "grafting trees" fault attacks on SPHINCS+). `--redundant`
  builds every FORS tree twice and signs only if both agree, at twice the signing time (1.8 s instead of 0.9 s).
  Use it wherever faults can be induced or memory is not ECC; the SDK's WebAssembly signer offers the same
  (`redundant: true`), and there the two computations run on different workers.
- Nothing counts signatures. NIST does not approve the SP 800-230 sets for general-purpose use and leaves it to
  users to make sure a key never exceeds 2^24 signatures. A vault root that signs a few times a day stays far
  below that; keys that sign per payment must use `sha2-128s`.
- This is a research tool: secrets pass on the command line. Keep keys that guard funds on an offline machine.

## Signing in parts

`parts` splits a signature into independent pieces. A plan fixes what the signature reveals (R, the XMSS leaf and
one leaf per FORS tree); each FORS tree is then built as 2^split subtrees, each returning its root and, for the
subtree that holds the revealed leaf, the path inside it; one more part is the path under the XMSS leaf.
`parts::finish` recomputes the plan from the secret key and refuses parts built from any other plan (each part
carries a hash of the plan, SK.seed included), or for another subtree or split. It checks that each revealed leaf
climbs to the root its part reports, compares the two copies of each part when redundant, builds the levels above
the subtrees twice, assembles the signature and verifies it. Key generation splits the same way, into ranges of the
tree cache's level; a fault there yields a key whose tree cache cannot be rebuilt and whose leaves in one subtree
never sign, which leaks nothing (native key generation behaves the same). `sign` runs these pieces on rayon's threads; any split gives the
same bytes, and the Rust tests check that against signatures of the single-pass signer this crate had before.

Plans and parts serialize to bytes, so they can cross a message channel unread. A plan carries SK.seed and is as
secret as the key.

## WebAssembly

`wasm/` is the crate the SDK runs in Web Workers: `parts` behind a C interface with no imports (no wasm-bindgen,
no WASI), 108 KB. The `parallel` feature, which pulls in rayon, is off there. Build it with `npm run build:wasm` in
`sdk/`, which writes `sdk/wasm/slh-dsa-sha2-128-24.wasm` (needs `rustup target add wasm32-unknown-unknown`).

WebAssembly has no SHA instructions, so the module hashes eight independent inputs at once with 128-bit SIMD
(`src/lanes.rs`, built with `+simd128`): neighbouring leaves, and pairs of nodes on the same level. Two groups of
four lanes run side by side, because one SHA-256 round is a long chain of dependent operations; the second chain
fills the gaps. That is 1.8 times the speed of one hash at a time, close to what SIMD SHA-256 can do; the tests check
the lane code against the scalar hash natively. The module needs WebAssembly SIMD: Chrome 91, Firefox 89, Safari
16.4 or Node.js 16.4 and newer.

The SDK's compact signer (`createCompactPQSigner` in `sdk/src/compact`) splits each FORS tree into 16 subtrees of
2^20 leaves, so a signature is 96 tasks of about 0.2 s plus the XMSS part, spread over one worker per core with
plain messages: no SharedArrayBuffer, so the page needs no cross-origin isolation. Measured on a 10-core laptop (4
performance and 6 efficiency cores):

| | Native (SHA instructions) | WebAssembly, one thread | Node, 10 worker threads | Chrome 158, 10 Web Workers |
|---|---|---|---|---|
| Signature with the tree cache | 0.9 s | 22 s (38 s before SIMD) | 3.9 s | 4.2 s |
| Signature, redundant FORS trees | 1.8 s | | 7.7 s | |
| Key generation (and its cache) | 4.0 s | about 85 s (estimated) | 16 s | 17 s (tree cache) |

Signatures, keys and tree caches are byte-identical to the native signer's. A signature takes about 5 s in
Firefox 159 and 6.5 s in WebKit 27.2, which gives a page at most 8 workers (measured by `compat/`).
