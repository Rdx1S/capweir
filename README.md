<p align="center">
  <img src="docs/assets/banner.webp" alt="Capweir: quantum-safe guardrails for AI agent treasuries. An ECDSA and SLH-DSA root on Safe, capped agent pockets, one-key brakes and a post-quantum escape hatch." width="100%">
</p>

<p align="center">
  <a href="https://github.com/Rdx1S/capweir/actions/workflows/ci.yml"><img src="https://github.com/Rdx1S/capweir/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="#how-it-is-tested"><img src="https://img.shields.io/badge/coverage-100%25-3ddc97" alt="Coverage: 100% of the lines and branches in contracts/src"></a>
  <a href="#how-it-works"><img src="https://img.shields.io/badge/Safe-v1.4.1%20%7C%20v1.5.0-12ff80" alt="Safe v1.4.1 and v1.5.0"></a>
  <a href="https://csrc.nist.gov/pubs/fips/205/final"><img src="https://img.shields.io/badge/SLH--DSA-NIST%20FIPS%20205-7c5cff" alt="SLH-DSA, NIST FIPS 205"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/status-unaudited%20%C2%B7%20testnet%20only-ffb547" alt="Status: unaudited, testnet only"></a>
</p>

<p align="center">
  <b>Give AI agents a controlled flow of funds, not keys.</b><br>
  Capweir turns an unmodified <a href="https://safe.global">Safe</a> into an agent treasury. Agents spend from capped,
  refilling pockets; the vault behind them answers only to a root that a quantum computer cannot break.
</p>

<p align="center">
  <a href="#why">Why</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#live-on-base-sepolia">Live run</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#use-the-sdk">SDK</a> ·
  <a href="#how-it-is-tested">Tests</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

> [!WARNING]
> **Research prototype.** The contracts are not audited. Use them on testnets, never with real funds.

<p align="center">
  <img src="docs/assets/demo.svg" alt="A recorded run of the demo. A Safe vault with an ECDSA key and a post-quantum key gives an AI agent a pocket of at most $0.03 per window. The agent buys market data over x402 until the window's budget runs out, the keeper refills the pocket in the next window, and the owner freezes everything with the post-quantum key alone." width="100%">
</p>
<p align="center"><sub>A real run of <a href="demo/README.md"><code>demo/</code></a> on a local fork of Base Sepolia, with the pauses shortened. <a href="#live-on-base-sepolia">See it live on Base Sepolia</a>, or <a href="#quick-start">run it yourself</a>: it needs no funds.</sub></p>

A weir is a low dam that lets a river through at a controlled rate. Capweir does the same for money: each agent gets
a capped budget that refills every window, and the treasury behind it stays locked by a hybrid root, a hardware-wallet
key **and** a post-quantum key, both checked on-chain.

## Why

**Agents need to spend, and a key is all or nothing.** An agent that pays for APIs over [x402](https://x402.org), or
acts on DeFi positions, has to sign on its own. Give it a key to the treasury, and one prompt injection or server
breach empties the vault.

**ECDSA has an expiry date.** An account publishes its public key with its first transaction, and a
cryptographically relevant quantum computer derives the private key from it with Shor's algorithm. NIST's transition
plan, [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), disallows quantum-vulnerable signatures such as ECDSA
after 2035. Treasuries outlive that.

**Nobody wants a new wallet.** Institutions run Safe with hardware wallets. Capweir keeps the Safe, its address and
the hardware wallet, and adds a post-quantum co-signer that today's EVM verifies, with no hard fork to wait for.

## How it works

```mermaid
flowchart LR
    subgraph root ["Root: both keys sign"]
        direction TB
        L["🔑 Hardware wallet<br/>ECDSA"]
        Q["🛡️ Post-quantum key<br/>SLH-DSA, FIPS 205"]
    end
    subgraph safe ["Unmodified Safe, threshold 2"]
        direction TB
        V[("Vault")]
        PM["PocketModule<br/>at most cap per window"]
        EH["EscapeHatchModule<br/>timelocked PQ-only migration"]
    end
    L -- "ECDSA signature" --> V
    Q -- "PQOwner, ERC-1271<br/>verified on-chain" --> V
    V --- PM
    V --- EH
    PM -- "refill ≤ cap" --> A1["🤖 Agent pocket"]
    PM -- "refill ≤ cap" --> A2["🤖 Agent pocket"]
    A1 -- "x402, transfers, DeFi" --> M(["🌐 Paid APIs and merchants"])
    A2 --> M
    subgraph ops ["Upkeep and brakes"]
        direction TB
        K["⚙️ Keeper<br/>refills, alerts, relays"]
        G["🛑 Any guardian<br/>one key"]
    end
    K -. "refill" .-> PM
    G -. "freeze" .-> PM

    classDef key fill:#7c5cff22,stroke:#7c5cff,stroke-width:1.5px
    classDef agent fill:#19d3b022,stroke:#19d3b0,stroke-width:1.5px
    classDef brake fill:#ffb54722,stroke:#ffb547,stroke-width:1.5px
    class L,Q key
    class A1,A2,M agent
    class G,K brake
```

> **The rule behind the design: removing power takes one key; adding power takes both, or one key plus a delay that both
> can cancel.**

| | What it gives you |
|---|---|
| 🔐 **Hybrid root**<br><sub>`PQOwner` + an SLH-DSA verifier</sub> | Every Safe transaction needs a hardware-wallet ECDSA signature **and** an SLH-DSA signature (NIST FIPS 205) verified on-chain. A stolen key can at most start a timelocked migration, which the owner cancels with both keys; a quantum attacker who derives the ECDSA key still can't touch the vault. Use the standard SLH-DSA-SHA2-128s, or the compact SLH-DSA-SHA2-128-24 from NIST SP 800-230 (draft), which costs ~92k gas to verify. |
| 💧 **Capped pockets**<br><sub>`PocketModule`</sub> | Each agent spends from its own hot wallet, which the vault tops up to `cap` at most once per window. What the pocket already holds counts, so an agent spends at most `cap` per window, and `2 × cap` across a window boundary. The budget is the balance, so it works with any payment client (x402, transfers, DeFi), and a compromised agent gets no more than that until a guardian freezes it. |
| 🛑 **One-key brakes** | Any guardian can freeze every pocket, with an ECDSA key directly or with the post-quantum key through a signed message that any relayer can submit. An agent can quarantine its own pocket. Unfreezing needs the full threshold, PQ key included. |
| 🚪 **Escape hatch and backup key**<br><sub>`EscapeHatchModule`</sub> | When ECDSA can no longer be trusted, the post-quantum key alone starts a timelocked migration to PQ-only ownership. When the PQ key is lost, a backup PQ key kept offline starts a timelocked recovery. The Safe keeps its address, and cancelling either needs both keys. |
| 👥 **Multisig guard**<br><sub>`PQGuard`</sub> | For treasuries with several ECDSA owners, no Safe transaction passes without the PQOwner's signature. ECDSA owners cannot meet the threshold alone, even if every one of their keys is derived. |
| ⚡ **One-transaction setup**<br><sub>`VaultSetup`</sub> | The Safe is created with both modules enabled, the escape hatch armed and the guardians registered, and optionally with a backup key named and, for a multisig, PQGuard installed. |
| ⚙️ **Keeper**<br><sub>[`keeper/`](keeper/README.md)</sub> | Tops pockets up as their windows reset. It alerts on freezes, migrations, recoveries and budget, owner or module changes, and relays post-quantum signatures after simulating them. It holds a gas key and no authority over funds. |
| 🧩 **SDK**<br><sub>[`@capweir/sdk`](sdk/README.md)</sub> | SLH-DSA keys and signatures in Node and in browsers (WebAssembly on worker threads), a root key held by a passkey, Safe signature packing, and an x402 signer that refuses any payment the pocket cannot cover. |

The design, the threat model and the known limitations are in [docs/architecture.md](docs/architecture.md).

## Live on Base Sepolia

The same demo ran on Base Sepolia itself on 14 December 2026, with the [x402.org](https://x402.org) facilitator
settling the payments. Every step is a transaction on BaseScan:

| Step | What happened on-chain | BaseScan |
|---|---|---|
| **Vault** | A Safe owned by an ECDSA key and a PQOwner (SLH-DSA-SHA2-128s), threshold 2, funded with $0.50 of test USDC. | [vault](https://sepolia.basescan.org/address/0x76CcbAD9F28eB3f21262545584e880f525ecEE8b) · [funding](https://sepolia.basescan.org/tx/0x4066425fe20ba88157b89e52887449c4350d3ac2e769b04750f5c21e8ab83c11) |
| **Pocket** | Both keys give the agent at most $0.03 per 60 s window. The 7,856-byte SLH-DSA signature is checked on-chain: 953k gas, calldata included. | [grant](https://sepolia.basescan.org/tx/0x2ac17b60583efb0ba4c844fbe8871dab4c506435b73b425ae724568a22f663f7) · [agent pocket](https://sepolia.basescan.org/address/0x507cE3E5263730E3F24135188E52e115CE246b68) |
| **Window 1** | The keeper tops the pocket up, and the agent buys market data over x402, $0.01 a call, until the budget runs out. | [refill](https://sepolia.basescan.org/tx/0x7b9d7cefa0994698844308fd1efa639ffa9fce4d6ae70b7e2003ea71ae84ad8d) · payments [1](https://sepolia.basescan.org/tx/0x7117b75b79ddcd31a976fb8c15e4688397059ebe82b958c3aac6eca06fbd2663) [2](https://sepolia.basescan.org/tx/0x170799d2fefe83be749feef0a7bb70a9b40d80fffa30055340912bf8be028e08) [3](https://sepolia.basescan.org/tx/0x095dbecf8e0bfe5284c0f1cc6068aadf0395c5971302f78190077098abda8112) |
| **Window 2** | The budget resets, and the agent pays through the SDK's pocket guard. | [refill](https://sepolia.basescan.org/tx/0x848f274f43cb6999ec9a1c5c6c134f12573ab26f2ef549c80f919f3691ef048b) · [payment](https://sepolia.basescan.org/tx/0xf18473d924385e164f12d8176d71b30cb967c1b941443424c8b12aec51975371) |
| **Brake** | The owner freezes every pocket with the post-quantum key alone, and the keeper relays the signed message: 749k gas. | [freeze](https://sepolia.basescan.org/tx/0x0d74bfed4dafe0c07ec12e52a1d359ef4649cc78bc2a952b547912bcce5f7b5d) |
| **Frozen** | The agent spends the $0.02 left in its pocket and nothing more. A refill reverts with `Frozen()`. | payments [1](https://sepolia.basescan.org/tx/0x1937ad1f65b650a5282ec2c65251eb58511d0aa509d50750420ba33da38cec25) [2](https://sepolia.basescan.org/tx/0xf524ad9cc9149761e56dfe04d178e6adbec43f39107cbb8fda2207473d63c437) |

The agent paid $0.06 in all. The vault keeps the other $0.44, frozen until both keys agree. Contracts:
[PQOwner](https://sepolia.basescan.org/address/0x6a61800846D35239A4E28319bC7ce75CD500912B) ·
[SLH-DSA verifier](https://sepolia.basescan.org/address/0x1525856E38aDCdC47999472752ce3a9e904D1731) ·
[PocketModule](https://sepolia.basescan.org/address/0xE909e46C883bFe2694C3e522430edCBE4A51ECBd) ·
[EscapeHatchModule](https://sepolia.basescan.org/address/0x6Ed1f39c4201E17e3f12554E973A43c485053fac) ·
[VaultSetup](https://sepolia.basescan.org/address/0xE170A248A1db0b0520E218fa1dA9a3c6C64c6025).
An earlier run, on 6 December with v0.1.0's loop-based verifier, used 1.15M gas for the
[grant](https://sepolia.basescan.org/tx/0xfe14314fbe38de000f0c0703c18d16a5f08aa962a7ea107a469a56a3901ae9bb) and 952k for the
[freeze](https://sepolia.basescan.org/tx/0xe25c2be84d6ff3c6ac732886dbe62ba775dff158d9059551f8d8a3f0c1ededa8).

## Quick start

You need [Foundry](https://getfoundry.sh) 1.x and Node.js 22.18 or newer, which runs the TypeScript directly.

**Watch an agent pay from its pocket**, on a local fork of Base Sepolia, with no funds:

```sh
git clone --recursive https://github.com/Rdx1S/capweir.git && cd capweir
(cd contracts && forge build)
(cd sdk && npm install) && (cd keeper && npm install)
cd demo && npm install && npm run init   # writes fresh testnet keys to demo/.env
npm run fork                             # terminal 1: a local fork of Base Sepolia
npm run demo:local                       # terminal 2: the run shown above
```

To run it live on Base Sepolia, fund one relayer address from a faucet and run `npm run demo:live`. Every step then
prints a BaseScan link, as in the [run above](#live-on-base-sepolia); see [demo/README.md](demo/README.md).

**Run the tests:**

```sh
(cd contracts && forge test)                   # real SLH-DSA signatures, through the SDK (ffi)
(cd contracts && scripts/test-safe-1.5.0.sh)   # the same suite on Safe v1.5.0
(cd sdk && npm test)                           # ~1 min: signs in Node and, if installed, Chrome
(cd keeper && npm test)                        # against the real contracts on anvil
(cd demo && npm test)                          # the x402 pocket guard on the stock x402 client
(cd tools/slh-dsa && cargo build --release)    # optional, needs Rust: the compact-set Safe test
(cd compat && npm install && npm run browsers && npm test)   # optional: bundlers, 3 browsers
```

## Use the SDK

Sign for a PQOwner with the compact parameter set. With the key's 16 KiB tree cache, a signature takes about 1 s on a
10-core laptop with the Rust signer in [`tools/slh-dsa`](tools/slh-dsa/README.md), or about 4 s in a browser or in
Node with the SDK's WebAssembly signer. That signer runs one worker per core and hashes eight inputs at a time with
SIMD. Making a key takes 4 s natively or about 16 s in WebAssembly, once. Install it with `npm install @capweir/sdk`, or
build it from the repository as [`sdk/README.md`](sdk/README.md#install) shows.

```ts
import { createCompactPQSigner, pqOwnerDigest } from '@capweir/sdk';

const signer = createCompactPQSigner(); // Web Workers in a browser, worker threads in Node
const { publicKey, secretKey, cache } = await signer.generateKeyPair(); // the cache is public
const digest = pqOwnerDigest({ chainId, pqOwner, hash }); // the Safe transaction's hash
const signature = await signer.sign(secretKey, digest, { cache });
```

**Keep the root key in a passkey.** In a browser, the WebAuthn PRF extension gives the passkey's secret bytes, and the
seed is derived from them each time the key signs, behind the user's biometric or PIN. Nothing secret is stored: the
public key and the tree cache are, and `recoverPasskeyRootKey` rebuilds them from the public key on chain.

```ts
// Public: store it. The passkey keeps the secret.
const key = await createPasskeyRootKey(signer, { rpName: 'Treasury', userName: 'Root key' });
const rootKey = await unlockPasskeyRootKey(key); // asks the user, then derives the seed
const signature = await signer.sign(rootKey, digest, { cache: key.cache });
rootKey.fill(0);
```

Each unlock gives the seed to the page's JavaScript, so unlock on a dedicated signing origin. Synced passkeys share
the secret with their provider ([limits](docs/architecture.md#known-limitations)).

**Let an agent pay over x402 only what its pocket can cover.** The guard is the agent's signer: the stock x402
client signs through it, never with the agent's key.

```ts
import { createPocketPaymentGuard } from '@capweir/sdk';
import { ExactEvmScheme } from '@x402/evm/exact/client';
import { wrapFetchWithPayment, x402Client } from '@x402/fetch';

const guard = await createPocketPaymentGuard({
  client: publicClient, // a viem public client
  pocket: { pocketModule, safe, id: pocketId },
  network: 'eip155:84532',
  signer: agentAccount, // the agent's key reaches x402 only through the guard
  payees: [merchant], // optional: who may be paid
  maxPerPayment: 10_000n, // optional: $0.01 in USDC
});
const client = x402Client.fromConfig({
  schemes: [{ network: 'eip155:84532', client: new ExactEvmScheme(guard.signer) }],
});
const pay = wrapFetchWithPayment(fetch, guard.install(client));
const response = await pay('https://api.example.com/market-data');
```

<details>
<summary><b>What the pocket guard checks before it signs</b></summary>

<br>

The guard signs EIP-3009 transfer authorizations from the pocket's agent, in the pocket's token and for the token's
own EIP-712 domain, and nothing else. For each one it checks what is signed, not what the merchant asked for:

- the payee against an allowlist;
- the amount against a per-payment limit, and against a fresh read of the pocket minus what the guard already holds,
  one payment at a time;
- the validity window against the chain's time.

It refuses what the pocket cannot pay: a frozen pocket, a short one, or a payment above the cap. It can also wait for
the keeper's refill. It caps outstanding authorizations in total and per payee address; a merchant can rotate
addresses, so `payees` is the stronger limit. It holds each authorization from before it is signed until the chain
shows it used or it expires.

A merchant that keeps a signature or never settles, a hook, an extension, a retry, even code that calls the scheme
directly: all of them reach the key through the guard. Code that holds the key itself does not, and the pocket's
on-chain cap bounds that case. What the guard holds lives in the guard. Keep one guard per agent key, save it with
`persist` (called before each signature, so a crash loses nothing), and hand that `checkpoint()` to the next guard
across a restart.

</details>

Inside this repository the SDK runs as TypeScript, from `sdk/src/index.ts`. Installed from npm, it works without
settings in Node and in the browser builds of Vite, webpack, Rspack, Parcel and Next.js, which ship the signer's worker
and WebAssembly module on their own; esbuild has to be told where the two are. [`compat/`](compat/README.md) tests each
of them.

## Measured gas

Foundry, solc 0.8.28, optimizer 200 runs, Cancun rules. Verification and PQGuard's checks are the contracts' own
execution gas. The transfer and the refills are transactions as a receipt would show them, with the 21,000 base and
the calldata included.

| Operation | SLH-DSA-SHA2-128s | SLH-DSA-SHA2-128-24 (SP 800-230 draft) |
|---|---|---|
| Signature verification | 593k on average, 549k–653k (7,856-byte signature) | 92k on average, 89k–96k (3,856-byte signature) |
| Hybrid Safe transfer (ECDSA + SLH-DSA, Safe v1.4.1) | 797k on average, 752k–856k: verification and 203k for the rest, with ~8 KB of calldata | 228k on average, 225k–232k: verification and 136k for the rest, with ~4 KB of calldata |
| Pocket refill (ERC-20), when the pocket holds funds / is empty | 68k / 85k | 68k / 85k |
| PQGuard's checks per Safe transaction | ~21k | ~21k |

Verification depends on the message signed: the first row gives the mean and range over 64 and 32 signed messages,
which `FOUNDRY_PROFILE=gas forge test -vv` repeats in `contracts/`. The rest of a transfer does not, so the second row
adds it to that mean and range: 203k with the standard set and 136k with the compact one, from one measured transfer
each (792k and 226k). They were transfers to an account that exists, from a Safe that has transacted before. A Safe's
first transaction also creates its nonce slot, and a transfer to a never-used address creates that account, so both
cost more.

Written out, the verifiers are larger, so deploying one costs more: 3.5M gas for the 128s verifier (0.5M before) and
1.9M for the compact one (0.5M before). That happens once per chain, since every PQOwner can point to the same
deployment, and pays for itself after about 17 and 27 verifications.

The SLH-DSA-SHA2-128-24 verifier of [SPHINCS-](https://github.com/nconsigny/SPHINCS-) takes 136k on average
(129k–139k) on the same 17 signatures, the 16 test vectors and one of SPHINCS-'s own, against 92k (87k–94k) for this
one, both compiled with this repository's settings. `contracts/scripts/bench-sphincs-minus.sh` fetches SPHINCS-'s
verifier at a pinned commit and runs both.

Root operations are rare by design: setting budgets, freezing, migrating. Even the standard set is affordable on L1
and negligible on L2s, and the compact set cuts a root transaction by about 70%. In exchange, a compact key must never
sign more than 2^24 messages, signing is heavier, and NIST does not approve the draft sets for general-purpose use.

## How it is tested

- **165 Foundry tests**, on Safe v1.4.1 and on v1.5.0, with no contract change between them: unit and fuzz tests,
  and real Safe transactions signed with an ECDSA key and SLH-DSA keys.
- **100% of the lines, statements, branches and functions in `contracts/src`** run under `forge coverage`.
- **Mutation testing with two tools.** Every change they make to the contracts that compiles either fails a test or
  was reviewed as equivalent.
- **Known-answer vectors** from independent implementations:
  [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum) for FIPS 205, and one from
  [SPHINCS-](https://github.com/nconsigny/SPHINCS-) for the compact set. A bit flipped anywhere in a signature must
  make it invalid.
- **The SDK** (67 tests), **the keeper** (33, against the real contracts on anvil), **the demo's x402 guard** (9) and
  **the packed SDK** under six bundlers and in Chrome, Firefox and WebKit (20).

<details>
<summary><b>How the verifier is checked</b></summary>

<br>

- Known-answer vectors from an independent FIPS 205 implementation (noble-post-quantum), in `contracts/test/fixtures`.
- noble supports only w = 16, so the compact set's vectors come from `tools/slh-dsa`. Both parameter sets run the
  same Rust code, and on SLH-DSA-SHA2-128s it matches noble byte for byte: same keys, identical deterministic
  signatures, and each side accepts the other's randomized signatures. The Rust signer and the Solidity verifier
  are separate implementations, but written by the same team.
- The compact set is also checked against a vector [SPHINCS-](https://github.com/nconsigny/SPHINCS-) published: one
  of its known-answer vectors, made by its Vulkan signer, which it reports bit-exact with its C reference, and
  accepted by its verifier. Our verifier accepts it, and `tools/slh-dsa` reproduces its key and its signature byte
  for byte from the same seed (`contracts/test/fixtures/slh-dsa-sha2-128-24-third-party.json`). NIST's ACVP
  vectors are the check to add if they come to cover the draft sets.
- The Rust signer verifies every signature before releasing it, and its tree cache yields byte-identical
  signatures (Rust tests, the fixture script, and the compact Safe test, which signs through the cache).
  Verification cannot see a fault inside a FORS tree, so `--redundant` (`redundant: true` in the SDK) builds those
  trees twice and signs only if both agree; see [Safety checks](tools/slh-dsa/README.md#safety-checks).
- The SDK's WebAssembly signer reproduces the native vectors byte for byte, in Node's worker threads and in the
  Web Workers of Chrome, Firefox and WebKit, and generates the same keys and tree caches.
- Fuzzing: flipping any single bit of a signature must make it invalid.
- Both verifiers are generated by [`gen-verifiers.mts`](contracts/scripts/gen-verifiers.mts), and CI fails if the
  committed ones differ from what it writes. Their code is written out, so every written-out branch needs a signature
  that takes it: the compact set's 16 vectors reach each of them, and the 128s vectors reach theirs across the
  hypertree's seven layers. If any SHA-256 call fails, verification reverts, and so it does on a chain whose address
  0x02 holds no precompile, where a call succeeds and returns nothing. The tests fail a signature's hashes one at a
  time, and an early one of every vector, so each written-out level of a tree runs after a failed hash on both of its
  sides. A test twin of each, written by the generator from the same code, matches the loop-based verifiers of v0.1.0
  root for root on random signatures and on chosen messages whose checksums no signature reaches. The gas each vector's
  verification takes is pinned, so a change in what verification costs fails a test too, even one that adds work whose
  result nothing reads. Each vector also verifies in calldata other encoders could send: the key and the signature in
  the other order, the signature off the 32-byte grid, padding that is not zero, the calldata cut at the signature's
  last byte. A verifier that read them from where the standard encoding puts them would pass every other test.
- End to end: real Safe transactions signed by an ECDSA key and an SLH-DSA key, on Safe v1.4.1 and v1.5.0. The
  SDK's encodings are cross-checked against Solidity through `vm.ffi`. The contracts need no change between the
  two versions: v1.5.0 calls the PQOwner's `isValidSignature(bytes32,bytes)` where v1.4.1 calls the legacy form,
  and passes a failed call's revert reason on where v1.4.1 says GS013.

</details>

<details>
<summary><b>How the tests are checked</b></summary>

<br>

- Coverage (`forge coverage --no-match-coverage '^test/'`): the tests run every line, statement and branch in
  `contracts/src`. Without the flag, the report's total also counts the reference verifiers and helpers in `test/`.
- Mutation testing: two scripts change a contract a little at a time and rerun its suites on each change. A change
  the suites still pass is behaviour that no test pins.
  [`mutation-test.sh`](contracts/scripts/mutation-test.sh) runs slither-mutate: a revert in place of a statement,
  a statement removed, an operator or a type swapped.
  [`mutate-operators.mts`](contracts/scripts/mutate-operators.mts) covers what that tool leaves out. In
  conditions it flips and shifts every comparison (slither-mutate compares no addresses), takes every operand
  out of a chain of `||` or `&&`, and drops every negation; in assembly, where the verifiers do their work, it
  swaps the operations, moves each offset and count by one, and takes out each check.
  Of the changes the two tools make, the suites pass only on ones that cannot matter: `== 0` to `<= 0` or `!= 0` to
  `> 0` on an unsigned number, a constant made immutable, a narrower type that still holds every value, a check that
  the lines after it repeat, and in assembly an offset or a size moved within the room the code leaves, a loop bound
  moved within its step, or a zero written as a one into a byte the code overwrites before reading it. Neither tool
  reorders statements or pins an argument to a fixed place in calldata, so those changes have tests of their own: a
  refill that paid before opening its window, which an agent contract re-entering from a transfer of the native coin
  could repeat about 60 times in a transaction of 2^24 gas, and again each window, until the Safe is empty; and a
  verifier that reads its arguments where the standard encoding puts them.
- The SDK's pocket guard was checked the same way with Stryker. Its tests catch 94% of the changes, and what is
  left is equivalent, a message's text, or caught only by the test that runs on anvil.

</details>

<details>
<summary><b>Repository layout</b></summary>

<br>

```
contracts/                  Foundry project
  src/verifiers/            SLH-DSA over the SHA-256 precompile: SlhDsaSha2_128sVerifier
                            (FIPS 205) and SlhDsaSha2_128_24Verifier (SP 800-230 draft),
                            generated by scripts/gen-verifiers.mts
  src/PQOwner.sol           ERC-1271 post-quantum co-signer for Safe (both 1271 forms)
  src/PocketModule.sol      agent budgets, guardians, freezing
  src/EscapeHatchModule.sol timelocked migration to PQ-only owners; recovery to a backup key
  src/PQGuard.sol           keeps the PQ signature mandatory in multisigs
  src/VaultSetup.sol        one-transaction vault setup (delegatecalled by Safe.setup)
  test/                     unit, fuzz and Safe integration tests with real SLH-DSA signatures
  scripts/                  the verifier generator; the suite on Safe v1.5.0; mutation testing; the SPHINCS- bench
sdk/                        TypeScript SDK, @capweir/sdk (viem + noble-post-quantum)
  src/pq.ts                 key generation, signing, PQOwner digests
  src/compact/              the compact set in WebAssembly, on Web Workers or worker threads
  src/pocket.ts             pockets on chain; the x402 signer that pays only what a pocket can
  src/passkey.ts            a root key held by a passkey (WebAuthn PRF), nothing secret stored
  src/safe.ts               Safe signature packing (ECDSA + contract signatures)
  src/messages.ts           EIP-712 digests for freezing, the escape hatch and recovery
  wasm/                     the signer module, built from tools/slh-dsa/wasm
  scripts/                  the package build, the Foundry ffi bridge, test vector generators
tools/slh-dsa/              Rust FIPS 205 signer, both sets, multi-threaded; wasm/ for the SDK
keeper/                     refills pockets, alerts on vault events, relays signed brakes
demo/                       x402 demo on Base Sepolia (live) or a local fork
compat/                     the packed SDK in Node, under bundlers, in Chrome, Firefox, WebKit
docs/architecture.md        design, threat model, limitations
```

</details>

## Roadmap

- [x] Hybrid root, capped pockets, one-key brakes, escape hatch and one-transaction setup on an unmodified Safe
- [x] The compact SLH-DSA-SHA2-128-24 verifier (~92k gas), the Rust signer and the SDK's WebAssembly signer
- [x] Keeper, PQGuard for multisigs, a root key held by a passkey, a backup post-quantum key, the x402 pocket guard
- [ ] Track SP 800-230 to its final version
- [ ] Policies for agents that act on vault positions (Smart Sessions or Zodiac Roles, plus value-at-risk limits)
- [ ] Root-key UX: an offline signing app around `tools/slh-dsa`, hardware and HSM signing
- [ ] EIP-8141 frame transactions (planned for Hegotá), leanSPHINCS transactions (J* on the Strawmap) and aggregation
  as in draft EIP-8288
- [ ] External audit

## Security

Capweir guards money, and it is not audited yet. Please report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/Rdx1S/capweir/security/advisories/new), not in public
issues. [SECURITY.md](SECURITY.md) says what to include and what is in scope.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, test and propose a
change; everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Support

Capweir is an independent open-source research prototype. If it is useful to you, donations help pay for further
research and an external audit:

- **ETH or USDC** on Ethereum, Base or Arbitrum: `0x1485097868d5Dd79b7EC424C48b95E9c7aF81843`
- **USDT** on Tron (TRC-20): `TULspMP4ubbVX2tzmwzDJsg7qrzTSq7sDn`

Send each coin only on the network named beside it.

## Acknowledgements

Capweir stands on [Safe](https://github.com/safe-global/safe-smart-account),
[noble-post-quantum](https://github.com/paulmillr/noble-post-quantum),
[OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts), [Foundry](https://getfoundry.sh),
[viem](https://viem.sh) and [x402](https://x402.org), and on NIST's work on
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

## License

[Apache-2.0](LICENSE). The Capweir name and logo are not licensed for use as your own brand.
