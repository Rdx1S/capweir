# Capweir

**Quantum-safe guardrails for AI agent treasuries.** Give agents a controlled flow of funds, not keys.

A weir is a low dam that lets a river through at a controlled rate. Capweir does the same for money: AI agents
get a capped, refilling budget, while the treasury behind them stays locked by a root that a quantum computer
cannot break.

> **Status: research prototype.** Not audited. Do not use it with real funds.

## What it does

Capweir turns an unmodified [Safe](https://github.com/safe-global/safe-smart-account) (v1.4.1 tested) into an
agent treasury:

| Piece | What it gives you |
|---|---|
| **Hybrid root** (`PQOwner` + `SlhDsaSha2_128sVerifier`) | Every Safe transaction needs a hardware-wallet ECDSA signature **and** a NIST FIPS 205 SLH-DSA signature verified on-chain. A classical attacker must steal both keys; a quantum attacker who derives the ECDSA key still cannot move funds. |
| **Pockets** (`PocketModule`) | Each agent spends from its own hot wallet, which the vault tops up to at most `cap`, by at most `cap` per window. The budget is the balance, so it works with any payment client (x402, transfers, DeFi), and a compromised agent loses at most its pocket. |
| **One-key brakes** | Any guardian can freeze every pocket: an ECDSA key directly, or the post-quantum key through a signed message any relayer can submit. An agent can quarantine its own pocket. Unfreezing needs the full hybrid threshold. |
| **Escape hatch** (`EscapeHatchModule`) | When ECDSA can no longer be trusted, the post-quantum key alone starts a timelocked migration to PQ-only ownership. The Safe keeps its address and positions. Cancelling needs both keys. |
| **One-transaction setup** (`VaultSetup`) | The Safe is born with both modules enabled, the escape hatch armed and the guardians registered. |

The rule behind the authority model: **removing power takes one key, adding power takes both.**

```
                 ┌──────────── Safe (threshold 2) ────────────┐
 Ledger (ECDSA) ─┤ owner                                      │
 PQ key (SLH-DSA)┤ owner = PQOwner ──► SlhDsaSha2_128sVerifier │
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

| Operation | Gas |
|---|---|
| SLH-DSA-SHA2-128s verification (7,856-byte signature) | ~800k |
| Hybrid Safe transfer (ECDSA + SLH-DSA, Safe v1.4.1) | ~1.04M, plus ~8 KB of calldata |
| Pocket refill (ERC-20, first top-up) | ~106k |

Root operations are rare by design (setting budgets, freezing, migrating), so this is affordable on L1 and
negligible on L2s. The roadmap brings verification to ~150k with a limited-signature parameter set.

## Repository layout

```
contracts/                  Foundry project
  src/verifiers/            SlhDsaSha2_128sVerifier: FIPS 205 verification over the SHA-256 precompile
  src/PQOwner.sol           ERC-1271 post-quantum co-signer for Safe (both 1271 forms)
  src/PocketModule.sol      agent budgets, guardians, freezing
  src/EscapeHatchModule.sol timelocked migration to PQ-only ownership
  src/VaultSetup.sol        one-transaction vault configuration (delegatecalled by Safe.setup)
  test/                     unit, fuzz and Safe integration tests with real SLH-DSA signatures
sdk/                        TypeScript SDK (viem + noble-post-quantum)
  src/pq.ts                 key generation, signing, PQOwner digests
  src/safe.ts               Safe signature packing (ECDSA + contract signatures)
  src/messages.ts           EIP-712 digests for freezing and the escape hatch
  scripts/ffi.ts            bridge used by Foundry tests (vm.ffi)
  scripts/gen-fixtures.ts   known-answer vectors for the verifier
demo/                       x402 demo on Base Sepolia (live) or a local fork
docs/architecture.md        design, threat model, limitations
```

## Quick start

Requirements: [Foundry](https://getfoundry.sh) 1.x and Node.js 22.18 or newer (the SDK runs TypeScript natively).

```sh
git clone --recursive <repo-url> capweir && cd capweir
(cd sdk && npm install && npm test)
(cd contracts && forge test)   # signs with real SLH-DSA keys through the SDK (ffi)
```

## How the verifier is checked

- Known-answer vectors from an independent FIPS 205 implementation (noble-post-quantum), see
  `contracts/test/fixtures`.
- Fuzzing: flipping any single bit of a signature must make it invalid.
- End-to-end: real Safe v1.4.1 transactions signed by an ECDSA key and an SLH-DSA key; the SDK's encodings are
  cross-checked against Solidity through `vm.ffi`.

## Roadmap

1. Compact verifier: NIST SP 800-230 limited-signature parameter set (SLH-DSA-SHA2-128-24, ~150k gas).
2. Policies for agents that act on vault positions (Smart Sessions or Zodiac Roles plus value-at-risk limits).
3. x402 client helpers and a pocket keeper/monitor (refills, alerts on `Initiated` and `SafeFrozen`).
4. Root-key UX: offline signer (Rust/WASM), passkey-PRF-protected PQ seed, hardware and HSM signing.
5. Guard for multisigs with several ECDSA owners, so the PQ signature stays mandatory.
6. EIP-8141 frame transactions and leanSPHINCS once Hegotá and I* ship (EIP-8288 aggregation).
7. External audit.
