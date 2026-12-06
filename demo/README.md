# Capweir demo: an AI agent pays over x402 from a capped pocket

A two-minute, end-to-end run on Base Sepolia:

1. **Vault.** A Safe whose owners are an ECDSA key (stand-in for a hardware wallet) and a `PQOwner` holding an
   SLH-DSA (FIPS 205) key, with threshold 2. It is created and configured in one transaction.
2. **Budget.** The owner gives the agent a pocket: at most $0.03 per window. The transaction carries a 7,856-byte
   post-quantum signature that the chain verifies.
3. **Paid API.** `GET /market-data` costs $0.01 in USDC over [x402](https://x402.org) (`@x402/express`).
4. **Window 1.** The keeper ([`keeper/`](../keeper/README.md)) starts watching the vault and tops up the pocket.
   The agent, a stock `@x402/fetch` client with no Capweir code, buys data until its pocket is empty; the next
   payment is refused and no refill is due. The same client signing through the SDK's pocket guard signs nothing
   at that point and says why: the pocket is short, and when the next window opens. `npm test` runs the guard on
   the stock client against hostile merchants (no network).
5. **Window 2.** The budget resets; the pocket is topped up again, and the agent pays through the pocket guard.
6. **Brake.** The owner freezes the vault with the post-quantum key alone. The signature needs no transaction
   from the key: the keeper relays it after simulating it, then reports the freeze. Refills now revert with
   `Frozen()`; the agent can spend only what is already in its pocket, and the guarded agent stops paying.

The agent's pocket never holds ETH or any key to the vault, and the x402 facilitator pays settlement gas.

## Run it locally (no funds needed)

A fork of Base Sepolia with the x402 facilitator logic running in-process:

```sh
(cd ../contracts && forge build)
(cd ../sdk && npm install) && (cd ../keeper && npm install)   # the demo runs the SDK and the keeper from their folders
npm install
npm run init          # writes demo/.env with fresh testnet keys
npm run fork          # terminal 1: anvil fork of Base Sepolia
npm run demo:local    # terminal 2
```

## Run it live on Base Sepolia

```sh
npm run init          # prints the relayer address, the only account to fund
```

Fund the relayer with test tokens, which faucets give away: about 0.0002 Base Sepolia ETH and 1 test USDC. The
[CDP faucet](https://portal.cdp.coinbase.com/onchain-tools/faucet) has both (0.0001 ETH or 1 USDC per claim, free
account); the [Circle faucet](https://faucet.circle.com) gives USDC without an account (network Base Sepolia). A first
run uses about 7.2M gas and 38 KB of calldata, roughly 0.00004 ETH at 0.006 gwei, and the demo checks the relayer's
balance against current fees before it sends anything. Then:

```sh
npm run demo:live
```

Live mode needs the same `forge build` and `npm install` steps as local mode. The first live run deploys the
contracts and the vault and saves them to `deployments/base-sepolia.json`; later
runs reuse them. Every step prints a BaseScan link, and x402 payments are settled by the public facilitator at
`https://x402.org/facilitator`.

## Knobs

| Variable | Default | Meaning |
|---|---|---|
| `POCKET_PERIOD` | 60 live, 15 local | budget window in seconds |
| `BASE_SEPOLIA_RPC_URL` | `https://sepolia.base.org` | RPC for live mode |
| `FACILITATOR_URL` | `https://x402.org/facilitator` | x402 facilitator for live mode |
| `DEMO_PORT` | 4402 | port of the paid API |

Keys in `demo/.env` are testnet-only and git-ignored. In production the post-quantum seed stays offline, and the ECDSA
owner is a hardware wallet.
