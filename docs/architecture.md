# Architecture and threat model

## Goals

1. Let AI agents pay and act on-chain without holding any key to the treasury.
2. Make the treasury's root of trust post-quantum today, without moving funds to a new address.
3. Stay compatible with the tools institutions already use: an unmodified Safe, hardware wallets, any payment client.

## Components

### SLH-DSA verifiers

Both verify pure-mode SLH-DSA with an empty context over a 32-byte message, `M' = 0x00 || 0x00 || message`, with
every tweakable hash on the SHA-256 precompile. The scheme is hash-based only, the most conservative post-quantum
assumption available. Public keys are 32 bytes in both sets.

| | `SlhDsaSha2_128sVerifier` | `SlhDsaSha2_128_24Verifier` |
|---|---|---|
| Standard | FIPS 205 | NIST SP 800-230, initial public draft (April 2026) |
| Parameters | h = 63, d = 7, a = 12, k = 14, w = 16 | h = 22, d = 1, a = 24, k = 6, w = 4 |
| Signatures per key | 2^64 (unlimited in practice) | at most 2^24 |
| Signature | 7,856 bytes | 3,856 bytes |
| Verification | ~800k gas | ~150k gas |
| Signing | ~1 s in JavaScript (noble), any FIPS 205 implementation or HSM | ~4 s per key, ~5 s per signature (Rust, 10 cores) |

Owners depend on the `IPQVerifier` interface only, so leanSPHINCS or the final SP 800-230 sets can be added
without touching account logic.

### PQOwner

An ERC-1271 contract holding one public key. It answers both `isValidSignature(bytes32,bytes)` (Safe >= 1.5.0, most
protocols) and the legacy `isValidSignature(bytes,bytes)` (Safe <= 1.4.1). The key signs
`keccak256(abi.encode(keccak256("PQOwner.v1"), chainId, pqOwner, hash))`, so a signature cannot be replayed through
another PQOwner that holds the same key. The key is immutable; rotating it means swapping the owner through the Safe.

### Hybrid Safe

Owners `{ECDSA key, PQOwner}`, threshold 2. Every Safe transaction (configuration, unfreezing, large transfers)
needs both signatures. Security is the stronger of the two keys against each attacker:

| Attacker | Has | Can do |
|---|---|---|
| Classical thief | one key | nothing on the Safe; can freeze pockets if that key is a guardian |
| Classical thief | both keys | everything (the root is compromised) |
| Quantum attacker | ECDSA key derived from its public key | nothing on the Safe; can freeze pockets (denial of service only); can drain at most the current pocket balances if agent hot keys are ECDSA |
| Compromised agent (server breach, prompt injection) | its pocket key | spend at most `cap` per window until frozen |

### PocketModule

A pocket is `(agent, token, cap, period)`. `refill` is permissionless and moves
`min(cap - pocketBalance, cap - toppedUpThisWindow)`, so:

- the pocket never holds more than `cap` after a refill;
- the Safe never sends more than `cap` per window;
- a refill that moves nothing changes no state, so nobody can grief the window.

Why the budget is a balance and not a signature policy: x402's exact scheme pays with an EIP-3009 authorization. For
a smart-account payer the token checks it through ERC-1271, which is a `view` call, so a signature policy cannot
record cumulative spending. A separate pocket enforces the budget for every client without adapters.

Freezing: the Safe, any guardian (directly or by EIP-712 signature, which works for ERC-1271 guardians such as a
PQOwner), or the pocket's own agent. Unfreezing goes through the Safe only and bumps a nonce that invalidates
outstanding freeze signatures.

### EscapeHatchModule

- `initiate`: post-quantum signature only, relayable, starts a delay of at least one day.
- `cancel`: Safe transaction, so both keys.
- `execute`: anyone after the delay; removes every owner except the PQOwner and sets the threshold to 1.

A quantum attacker cannot start or cancel the migration. A classical thief who copied the PQ key can start it;
the owner sees `Initiated` (monitoring is part of the product), cancels with both keys and rotates the PQ key.

## Design decisions

- **No ZK compression of single signatures.** A post-quantum proof (STARK) is 128-512 KB and costs millions of gas
  (EIP-8288 motivation), more than verifying the signature directly. A SNARK wrapper (Groth16, KZG) is small but
  breaks under a quantum computer, which defeats the purpose. Aggregation only pays off at mempool scale; EIP-8288
  will provide it at the protocol level.
- **Two parameter sets behind one interface.** FIPS 205 128s is standardized, has no practical signature limit and
  works with existing signers and HSMs. The SP 800-230 draft set cuts a root transaction from ~1.04M to ~331k gas
  and halves calldata, for a hard limit of 2^24 signatures per key and slower signing. A vault root signs a few
  times a day at most: 2^24 signatures last 46 years at 1,000 a day and about 4,600 years at 10 a day. The set fits
  roots that sign rarely and never fits keys that sign per payment.
- **Asymmetric authority.** Reducing power (freezing) takes one key; increasing it (configuring, unfreezing) takes
  both.

## Known limitations

- **Multisigs with several ECDSA owners.** If the threshold can be met by ECDSA owners alone, a quantum attacker can
  meet it and remove the modules. A Safe guard that requires the PQOwner's signature is on the roadmap; the tested
  setup is one ECDSA key plus one PQOwner.
- **Window bursts.** Windows roll from the first refill after expiry, so up to `2 × cap` can leave around a window
  boundary. A token bucket would smooth this.
- **Hot keys are classical.** Agent pocket keys are ordinary keys; the loss is bounded by the pocket, not prevented.
- **L2 posture.** On an L2 the vault is only as post-quantum as the L2's proof system and admin keys.
- **Signer ergonomics.** SLH-DSA-SHA2-128s signing takes about a second in JavaScript and signatures are 7.9 KB.
  The compact set has no JavaScript signer yet (noble supports only w = 16): `tools/slh-dsa` signs in about 5 s on a
  laptop, and a WASM build for the SDK is on the roadmap. Hardware wallets do not sign SLH-DSA Ethereum transactions
  yet, so the PQ key should live offline and be used rarely.
- **Draft parameters.** SP 800-230 is an initial public draft; the compact set may change before it is final, and a
  vault would then move to a new PQOwner through the Safe. Nothing enforces the 2^24 limit on chain: the signer
  must count.
- **Not audited.**
