# slh-dsa: FIPS 205 signer for the vault root

A Rust implementation of SLH-DSA with the SHA2 instantiation for security category 1, for two parameter sets:

| Set | Standard | Key | Signature (10-core laptop) | Signature size |
|---|---|---|---|---|
| `sha2-128s` | FIPS 205 | instant | ~0.06 s | 7,856 bytes |
| `sha2-128-24` | NIST SP 800-230, initial public draft | ~4 s | ~5 s | 3,856 bytes |

`sha2-128-24` allows at most 2^24 signatures per key. Its signer has to rebuild a 2^22-leaf XMSS tree and six
2^24-leaf FORS trees, about 1.5 billion SHA-256 compressions, so the trees are built in parallel and SHA-256 runs on
the CPU's SHA instructions (the `sha2` crate's `asm` backend).

The SDK signs `sha2-128s` with noble-post-quantum, which does not support the w = 4 of `sha2-128-24`. This tool
fills that gap and produces the known-answer vectors of `SlhDsaSha2_128_24Verifier`. On `sha2-128s` it matches noble
byte for byte, checked by `sdk/scripts/gen-fixtures-128-24.ts`.

## Use

```sh
cargo build --release
B=target/release/slhdsa
$B keygen sha2-128-24 <48-byte seed hex>              # {"publicKey": PK.seed || PK.root, "secretKey": ...}
$B sign   sha2-128-24 <secret key hex> <message hex>  # hedged; add `det` for deterministic signing
$B verify sha2-128-24 <public key hex> <message hex> <signature hex>
```

Messages are signed in FIPS 205 pure mode with an empty context, as the on-chain verifiers expect. For a PQOwner,
sign `PQOwner.digest(hash)` (`pqOwnerDigest` in the SDK).

This is a research tool: secrets pass on the command line and nothing counts signatures. Keep keys that guard funds
on an offline machine.
