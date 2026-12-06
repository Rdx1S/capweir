# Capweir

**Quantum-safe guardrails for AI agent treasuries.** Give agents a controlled flow of funds, not keys.

A weir is a low dam that lets a river through at a controlled rate. Capweir does the same for money: AI agents
get a capped, refilling budget, while the treasury behind them stays locked by a root that a quantum computer
cannot break.

> **Status: research prototype.** Not audited. Do not use it with real funds.

## What it does

Capweir turns an unmodified [Safe](https://github.com/safe-global/safe-smart-account) (v1.4.1 and v1.5.0 tested)
into an agent treasury:

| Piece | What it gives you |
|---|---|
| **Hybrid root** (`PQOwner` + an SLH-DSA verifier) | Every Safe transaction needs a hardware-wallet ECDSA signature **and** a NIST FIPS 205 SLH-DSA signature verified on-chain. A classical attacker must steal both keys; a quantum attacker who derives the ECDSA key still cannot move funds. Two parameter sets: standard SLH-DSA-SHA2-128s, or the compact SLH-DSA-SHA2-128-24 from NIST SP 800-230 (draft), which caps a key at 2^24 signatures. |
| **Pockets** (`PocketModule`) | Each agent spends from its own hot wallet, which the vault tops up to at most `cap`, by at most `cap` per window. The budget is the balance, so it works with any payment client (x402, transfers, DeFi), and a compromised agent loses at most its pocket. |
| **One-key brakes** | Any guardian can freeze every pocket: an ECDSA key directly, or the post-quantum key through a signed message any relayer can submit. An agent can quarantine its own pocket. Unfreezing needs the full hybrid threshold. |
| **Escape hatch and backup key** (`EscapeHatchModule`) | When ECDSA can no longer be trusted, the post-quantum key alone starts a timelocked migration to PQ-only ownership. When the PQ key is lost, a backup PQ key, kept offline and not an owner, starts a timelocked recovery that puts it in the lost key's place (PQGuard follows); the escape hatch always comes first. The Safe keeps its address and positions. Cancelling either needs both keys; a start not executed in time lapses. |
| **Multisig guard** (`PQGuard`) | For treasuries with several ECDSA owners: every Safe transaction must count the PQOwner's signature among the signatures the Safe checks, so ECDSA owners alone cannot meet the threshold even with all their keys derived. Rotating the PQ key repoints the escape hatch in the same transaction. The vault keeps no fallback handler, which would sign for it (ERC-1271) without the guard; the guard and VaultSetup refuse one. |
| **One-transaction setup** (`VaultSetup`) | The Safe is born with both modules enabled, the escape hatch armed, the backup key named, the guardians registered and, for a multisig, PQGuard installed. |
| **Keeper** ([`keeper/`](keeper/README.md)) | Tops pockets up as their windows reset; alerts on freezes, escape-hatch and recovery starts, budget, owner and module changes, with reminders until a pending migration or recovery can run; relays post-quantum signatures after simulating them. It holds a gas key and no authority over funds. |

The rule behind the authority model: **removing power takes one key, adding power takes both.**

```
                 ┌──────────── Safe (threshold 2) ────────────┐
 Ledger (ECDSA) ─┤ owner                                      │
 PQ key (SLH-DSA)┤ owner = PQOwner ──► SLH-DSA verifier        │
                 │                                            │
                 │ modules: PocketModule ── refill ≤ cap/window ──► agent hot wallet ──► x402 / DeFi
                 │          EscapeHatchModule (PQ-only, timelocked)
                 └────────────────────────────────────────────┘
   freeze: any guardian (ECDSA tx or PQ signature via relayer)    unfreeze / configure: Safe tx (both keys)
```

## Demo

[`demo/`](demo/README.md) runs the whole story on Base Sepolia, or on a local fork with no funds. An agent pays
for data over x402 with a stock client, runs out of its window budget, gets topped up in the next window, and then
the owner freezes everything with the post-quantum key alone.

## Measured gas

Foundry, solc 0.8.28, optimizer 200 runs, execution gas only (calldata is extra).

| Operation | SLH-DSA-SHA2-128s | SLH-DSA-SHA2-128-24 (SP 800-230 draft) |
|---|---|---|
| Signature verification | ~800k (7,856-byte signature) | ~150k (3,856-byte signature) |
| Hybrid Safe transfer (ECDSA + SLH-DSA, Safe v1.4.1) | ~1.05M, plus ~8 KB of calldata | ~331k, plus ~4 KB of calldata |
| Pocket refill (ERC-20, first top-up) | ~106k | ~106k |
| PQGuard's checks per Safe transaction | ~20k | ~20k |

Root operations are rare by design (setting budgets, freezing, migrating), so even the standard set is affordable on
L1 and negligible on L2s. The compact set cuts a root transaction by two thirds. In exchange, a key must never
sign more than 2^24 messages (NIST does not approve the draft sets for general-purpose use), and signing is heavier.
With the key's 16 KiB tree cache, a signature takes about 1 s on a 10-core laptop with the Rust signer in
[`tools/slh-dsa`](tools/slh-dsa/README.md), or about 4 s in a browser or in Node with the SDK's WebAssembly
signer, which spreads the work over one worker per core and hashes eight inputs at a time with SIMD. A key takes
4 s natively or about 16 s in WebAssembly, once:

```ts
import { createCompactPQSigner, pqOwnerDigest } from 'pq-vault-sdk'; // sdk/ in this repository

const signer = createCompactPQSigner(); // Web Workers in a browser, worker threads in Node
const { publicKey, secretKey, cache } = await signer.generateKeyPair(); // the cache is public: keep it with the key
const signature = await signer.sign(secretKey, pqOwnerDigest({ chainId, pqOwner, hash }), { cache });
```

Inside this repository the SDK runs as TypeScript, from `sdk/src/index.ts`. For another project, `npm pack` in
`sdk/` builds a package of JavaScript and declarations. Node, Vite, webpack, Rspack, Parcel and Next.js take it
without settings and ship the signer's worker and WebAssembly module on their own; esbuild is told where the two
are. [`compat/`](compat/README.md) tests each of them in Chrome, and each way a worker can start in Firefox and
WebKit as well.

In a browser the root key can live in a passkey instead: the WebAuthn PRF extension gives the passkey's secret
bytes, from which the seed is derived each time the key signs, behind the user's biometric or PIN. Nothing secret
is stored; the public key and the tree cache are, and `recoverPasskeyRootKey` rebuilds them from the public key on
chain. Each unlock gives the seed to the page's JavaScript, so unlock on a dedicated signing origin; synced passkeys
share the secret with their provider ([limits](docs/architecture.md#known-limitations)).

```ts
const key = await createPasskeyRootKey(signer, { rpName: 'Treasury', userName: 'Root key' }); // public: store it
const rootKey = await unlockPasskeyRootKey(key); // the passkey asks the user, then the seed is derived again
const signature = await signer.sign(rootKey, digest, { cache: key.cache });
rootKey.fill(0);
```

## Repository layout

```
contracts/                  Foundry project
  src/verifiers/            SLH-DSA verification over the SHA-256 precompile: SlhDsaSha2_128sVerifier (FIPS 205)
                            and SlhDsaSha2_128_24Verifier (SP 800-230 draft)
  src/PQOwner.sol           ERC-1271 post-quantum co-signer for Safe (both 1271 forms)
  src/PocketModule.sol      agent budgets, guardians, freezing
  src/EscapeHatchModule.sol timelocked migration to PQ-only ownership; recovery to a backup PQ key
  src/PQGuard.sol           keeps the PQ signature mandatory in multisigs with several ECDSA owners
  src/VaultSetup.sol        one-transaction vault configuration (delegatecalled by Safe.setup)
  test/                     unit, fuzz and Safe integration tests with real SLH-DSA signatures
  scripts/                  the suite on Safe v1.5.0; mutation testing of one contract, with two tools
sdk/                        TypeScript SDK (viem + noble-post-quantum)
  src/pq.ts                 key generation, signing, PQOwner digests
  src/compact/              the compact set in WebAssembly, spread over Web Workers or worker threads
  src/pocket.ts             read a pocket on chain; a guard that makes an x402 client budget-aware
  src/passkey.ts            a root key held by a passkey (WebAuthn PRF): nothing secret is stored
  wasm/                     the signer module, built from tools/slh-dsa/wasm by scripts/build-wasm.ts
  src/safe.ts               Safe signature packing (ECDSA + contract signatures)
  src/messages.ts           EIP-712 digests for freezing, the escape hatch and recovery
  scripts/build.ts          the package `npm pack` ships: JavaScript and declarations in dist/
  scripts/ffi.ts            bridge used by Foundry tests (vm.ffi)
  scripts/gen-fixtures.ts   known-answer vectors for the 128s verifier (noble)
  scripts/gen-fixtures-128-24.ts  vectors for the compact verifier (Rust signer, checked against noble on 128s)
tools/slh-dsa/              Rust FIPS 205 signer for both parameter sets, multi-threaded; wasm/ is the SDK's build
compat/                     the packed SDK in Node, under bundlers, and in Chrome, Firefox and WebKit
keeper/                     refills pockets, alerts on vault events and state, relays signed brakes
demo/                       x402 demo on Base Sepolia (live) or a local fork
docs/architecture.md        design, threat model, limitations
```

## Quick start

Requirements: [Foundry](https://getfoundry.sh) 1.x and Node.js 22.18 or newer (the SDK runs TypeScript natively).

```sh
git clone --recursive <repo-url> capweir && cd capweir
(cd sdk && npm install && npm test)   # ~1 min: makes a compact key, signs in Node and, if installed, Chrome
(cd tools/slh-dsa && cargo build --release)   # optional: the compact-set Safe test, skipped without it
(cd contracts && forge test)   # signs with real SLH-DSA keys through the SDK and the Rust signer (ffi)
(cd contracts && scripts/test-safe-1.5.0.sh)   # the same suite on Safe v1.5.0 instead of the pinned v1.4.1
(cd keeper && npm install && npm test)   # the keeper against the real contracts on anvil
(cd demo && npm install && npm test)   # the SDK's x402 pocket guard on the stock x402 client
(cd compat && npm install && npm run browsers && npm test)   # optional: the packed SDK under bundlers, in 3 browsers
```

## How the verifier is checked

- Known-answer vectors from an independent FIPS 205 implementation (noble-post-quantum), see
  `contracts/test/fixtures`.
- noble supports only w = 16, so the compact set's vectors come from `tools/slh-dsa`. Both parameter sets run the
  same Rust code, and on SLH-DSA-SHA2-128s it matches noble byte for byte: same keys, identical deterministic
  signatures, and each side accepts the other's randomized signatures. The Rust signer and the Solidity verifier
  are separate implementations, but written by the same team: no third-party SP 800-230 vectors exist yet, and
  NIST's ACVP vectors or a second implementation are the check to add when they appear.
- The Rust signer verifies every signature before releasing it, and its tree cache yields byte-identical
  signatures (Rust tests, the fixture script, and the compact Safe test, which signs through the cache).
  Verification cannot see a fault inside a FORS tree, so `--redundant` (`redundant: true` in the SDK) builds those
  trees twice and signs only if both agree; see [Safety checks](tools/slh-dsa/README.md#safety-checks).
- The SDK's WebAssembly signer reproduces the native vectors byte for byte, in Node's worker threads and in the
  Web Workers of Chrome, Firefox and WebKit, and generates the same keys and tree caches.
- Fuzzing: flipping any single bit of a signature must make it invalid.
- End-to-end: real Safe transactions signed by an ECDSA key and an SLH-DSA key, on Safe v1.4.1 and v1.5.0; the
  SDK's encodings are cross-checked against Solidity through `vm.ffi`. The contracts need no change between the
  two versions: v1.5.0 calls the PQOwner's `isValidSignature(bytes32,bytes)` where v1.4.1 calls the legacy form,
  and passes a failed call's revert reason on where v1.4.1 says GS013.

## How the tests are checked

- Coverage (`forge coverage`): the tests run every line, statement and branch of the contracts.
- Mutation testing: two scripts change a contract a little at a time and rerun its suites on each change. A change
  the suites still pass is behaviour that no test pins.
  [`mutation-test.sh`](contracts/scripts/mutation-test.sh) runs slither-mutate: a revert in place of a statement,
  a statement removed, an operator or a type swapped.
  [`mutate-operators.mts`](contracts/scripts/mutate-operators.mts) covers what that tool leaves out. In
  conditions it flips and shifts every comparison (slither-mutate compares no addresses), takes every operand
  out of a chain of `||` or `&&`, and drops every negation; in assembly, where the verifiers do their work, it
  swaps the operations, moves each offset and count by one, and takes out each check.
  What the suites still pass after both are changes that cannot matter: `== 0` to `<= 0` on a length, a constant
  made immutable, a narrower type that still holds every value, a check that the lines after it repeat, and in
  assembly an offset or a size moved within the room the code leaves.
- The SDK's pocket guard was checked the same way with Stryker: its tests catch 94% of the changes, and what is
  left is equivalent, a message's text, or caught only by the test that runs on anvil.

## Roadmap

1. Compact set: track SP 800-230 to its final version (the verifier, ~150k gas, the Rust signer and the SDK's
   WebAssembly signer on Web Workers, about 4 s per signature on a 10-core laptop, are done).
2. Policies for agents that act on vault positions (Smart Sessions or Zodiac Roles plus value-at-risk limits).
3. Root-key UX: an offline signing app around `tools/slh-dsa`, hardware and HSM signing.
4. EIP-8141 frame transactions and leanSPHINCS once Hegotá and I* ship (EIP-8288 aggregation).
5. External audit.

Done since the first prototype: the keeper ([`keeper/`](keeper/README.md)), the compact set's WebAssembly signer,
PQGuard for multisigs with several ECDSA owners, a root key held by a passkey, a backup post-quantum key, and x402
helpers. `createPocketPaymentGuard` gives the agent a signer for a stock x402 client: the exact EVM scheme signs through
`guard.signer` instead of the agent's key (`new ExactEvmScheme(guard.signer)`). That signer signs EIP-3009 transfer
authorizations from the pocket's agent, in the pocket's token and for the token's own EIP-712 domain, and nothing
else. For each one it checks what is signed, not what the merchant asked: the payee against an allowlist, the amount
against a per-payment limit and against a fresh read of the pocket minus what it already holds, one payment at a time,
and the validity by the chain's time. It refuses what the pocket cannot pay (frozen, short, above its cap; optionally
waiting for the keeper's refill), caps outstanding authorizations in all and per payee address (a merchant can rotate
addresses: `payees` is the stronger limit), and holds each authorization from before it is signed until the chain
shows it used or it expires. A merchant that keeps a signature or never settles, a hook, an extension, a retry, even
code that calls the scheme directly: all reach the key through the guard. Code that holds the key itself does not,
and the pocket's on-chain cap bounds that case. What it holds lives in the guard: keep one guard per agent key, save
it with `persist` (called before each signature, so a crash loses nothing), and hand that `checkpoint()` to the next
guard across a restart.
