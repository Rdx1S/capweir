# Capweir demo: an AI agent pays over x402 from a capped pocket

A two-minute, end-to-end run on Base Sepolia:

1. **Vault.** A Safe whose owners are an ECDSA key (stand-in for a hardware wallet) and a `PQOwner` holding an
   SLH-DSA (FIPS 205) key, with threshold 2. It is created and configured in one transaction.
2. **Budget.** The owner gives the agent a pocket: at most $0.03 per window. The transaction carries a 7,856-byte
   post-quantum signature that the chain verifies.
3. **Paid API.** `GET /market-data` costs $0.01 in USDC over [x402](https://x402.org) (`@x402/express`).
4. **Window 1.** A keeper tops up the pocket. The agent, a stock `@x402/fetch` client with no Capweir code, buys
   data until its pocket is empty; the next payment is refused and no refill is due.
5. **Window 2.** The budget resets; the pocket is topped up again.
6. **Brake.** The owner freezes the vault with the post-quantum key alone (a signature any account can relay).
   Refills now revert with `Frozen()`; the agent can spend only what is already in its pocket.

The agent's pocket never holds ETH or any key to the vault, and the x402 facilitator pays settlement gas.

## Run it locally (no funds needed)

A fork of Base Sepolia with the x402 facilitator logic running in-process:

```sh
(cd ../contracts && forge build)
npm install
npm run init          # writes demo/.env with fresh testnet keys
npm run fork          # terminal 1: anvil fork of Base Sepolia
npm run demo:local    # terminal 2
```

## Run it live on Base Sepolia

```sh
npm run init          # prints the relayer address, the only account to fund
```

Fund the relayer with about 0.01 Base Sepolia ETH
([faucets](https://docs.base.org/base-chain/tools/network-faucets)) and about 1 test USDC
([Circle faucet](https://faucet.circle.com), network Base Sepolia), then:

```sh
npm run demo:live
```

The first live run deploys the contracts and the vault and saves them to `deployments/base-sepolia.json`; later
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
