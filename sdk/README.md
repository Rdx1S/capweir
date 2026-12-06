# @capweir/sdk

Post-quantum root keys for Safe, and budget-aware signing for AI agents. The TypeScript SDK of
[Capweir](https://github.com/Rdx1S/capweir).

> [!WARNING]
> Research prototype: the contracts it works with are not audited. Use it on testnets, never with real funds.

## What is inside

| | |
|---|---|
| **SLH-DSA keys** | `generatePQKeyPair`, `signPQ` and `verifyPQ` for SLH-DSA-SHA2-128s (NIST FIPS 205), on [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum). `pqOwnerDigest` and `signForPQOwner` sign for a PQOwner contract. |
| **Compact signer** | `createCompactPQSigner`: SLH-DSA-SHA2-128-24 (NIST SP 800-230, draft) in WebAssembly, spread over Web Workers in a browser or worker threads in Node. About 4 s per signature on a 10-core laptop, and ~150k gas to verify on chain. |
| **Passkey root key** | `createPasskeyRootKey`, `unlockPasskeyRootKey` and `recoverPasskeyRootKey`: the seed is derived from a passkey through the WebAuthn PRF extension each time the key signs. Nothing secret is stored. |
| **Safe signatures** | `packSafeSignatures` packs ECDSA and contract signatures in the order Safe checks them. |
| **Brakes and the escape hatch** | `freezeDigest`, `freezePocketCall`, `initiateDigest` and `recoverDigest`: the EIP-712 messages that freeze pockets, start a migration to PQ-only ownership, or start a recovery to the backup key. |
| **Pockets and x402** | `readPocket` reads an agent's pocket on chain. `createPocketPaymentGuard` is the agent's x402 signer: it signs only payments the pocket can cover. |

## Install

```sh
npm install @capweir/sdk
```

Or build it from the repository:

```sh
git clone https://github.com/Rdx1S/capweir.git && cd capweir/sdk
npm install && npm pack                      # writes capweir-sdk-0.1.0.tgz
cd /your/project && npm install /path/to/capweir-sdk-0.1.0.tgz
```

It needs Node.js 22.18 or newer, or a browser with WebAssembly SIMD (Chrome 91, Firefox 89, Safari 16.4). Node, Vite,
webpack, Rspack, Parcel and Next.js take the package without settings and ship the signer's worker and WebAssembly
module on their own. esbuild has to be told where the two are; see
[compat/README.md](https://github.com/Rdx1S/capweir/blob/main/compat/README.md).

## Sign for a PQOwner

```ts
import { createCompactPQSigner, pqOwnerDigest } from '@capweir/sdk';

const signer = createCompactPQSigner();
const { publicKey, secretKey, cache } = await signer.generateKeyPair(); // ~16 s, once
const digest = pqOwnerDigest({ chainId, pqOwner, hash }); // the Safe transaction's hash
const signature = await signer.sign(secretKey, digest, { cache });
```

## Keep the root key in a passkey

```ts
import { createCompactPQSigner, createPasskeyRootKey, unlockPasskeyRootKey } from '@capweir/sdk'

const signer = createCompactPQSigner();
// Public: store it. The passkey keeps the secret.
const key = await createPasskeyRootKey(signer, { rpName: 'Treasury', userName: 'Root key' });
const rootKey = await unlockPasskeyRootKey(key); // asks the user, then derives the seed
const signature = await signer.sign(rootKey, digest, { cache: key.cache });
rootKey.fill(0);
```

Each unlock gives the seed to the page's JavaScript, so unlock on a dedicated signing origin. Synced passkeys share the
secret with their provider; see the
[known limitations](https://github.com/Rdx1S/capweir/blob/main/docs/architecture.md#known-limitations).

## Let an agent pay over x402 only what its pocket can cover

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
```

The guard checks what is signed, not what the merchant asked for. It checks the payee, the amount against the pocket
minus what it already holds, and the validity window against the chain's time. It holds each authorization until
the chain shows it used or it expires. Save its state with `persist` and hand `checkpoint()` to the next guard after a
restart. The [main README](https://github.com/Rdx1S/capweir#use-the-sdk) explains what it checks and what it cannot
see.

## License

[Apache-2.0](https://github.com/Rdx1S/capweir/blob/main/LICENSE)
