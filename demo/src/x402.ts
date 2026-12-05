import type { Server } from 'node:http';
import { x402Facilitator } from '@x402/core/facilitator';
import { decodePaymentRequiredHeader, decodePaymentResponseHeader } from '@x402/core/http';
import { type FacilitatorClient, HTTPFacilitatorClient } from '@x402/core/server';
import { toFacilitatorEvmSigner } from '@x402/evm';
import { ExactEvmScheme as ExactEvmClient } from '@x402/evm/exact/client';
import { ExactEvmScheme as ExactEvmFacilitator } from '@x402/evm/exact/facilitator';
import { ExactEvmScheme as ExactEvmServer } from '@x402/evm/exact/server';
import { paymentMiddleware, x402ResourceServer } from '@x402/express';
import { wrapFetchWithPayment, x402Client } from '@x402/fetch';
import express from 'express';
import { type Address, type Hex, publicActions } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import type { PocketPaymentGuard } from '../../sdk/src/index.ts';
import { walletFor } from './chain.ts';
import { FACILITATOR_URL, MODE, NETWORK, PRICE, SERVER_PORT } from './config.ts';

/**
 * Live mode uses the public x402.org facilitator. Local mode runs the same facilitator logic in-process against
 * the fork, paying settlement gas from the relayer.
 */
export function createFacilitatorClient(relayerKey: Hex): FacilitatorClient {
  if (MODE === 'live') return new HTTPFacilitatorClient({ url: FACILITATOR_URL });
  const client = walletFor(relayerKey).extend(publicActions);
  const account = privateKeyToAccount(relayerKey);
  const signer = toFacilitatorEvmSigner({
    address: account.address,
    readContract: (args) => client.readContract({ ...args, args: args.args ?? [] } as never),
    verifyTypedData: (args) => client.verifyTypedData(args as never),
    writeContract: (args) => client.writeContract({ ...args, args: args.args ?? [] } as never),
    sendTransaction: (args) => client.sendTransaction(args as never),
    waitForTransactionReceipt: (args) => client.waitForTransactionReceipt(args),
    getCode: (args) => client.getCode(args),
  });
  const facilitator = new x402Facilitator().register(NETWORK, new ExactEvmFacilitator(signer));
  return {
    verify: (payload, requirements) => facilitator.verify(payload, requirements),
    settle: (payload, requirements) => facilitator.settle(payload, requirements),
    // same data; the facilitator types `network` as string, the client as `${string}:${string}`
    getSupported: async () => facilitator.getSupported() as Awaited<ReturnType<FacilitatorClient['getSupported']>>,
  };
}

/** A paid API: GET /market-data costs $0.01 in USDC on Base Sepolia, paid over x402. */
export async function startMarketDataServer(
  payTo: Address,
  facilitator: FacilitatorClient,
): Promise<{ url: string; close: () => Promise<void> }> {
  const resourceServer = new x402ResourceServer(facilitator).register(NETWORK, new ExactEvmServer());
  const app = express();
  app.use(
    paymentMiddleware(
      {
        'GET /market-data': {
          accepts: [{ scheme: 'exact', price: PRICE, network: NETWORK, payTo, maxTimeoutSeconds: 120 }],
          description: 'ETH/USD market snapshot',
          mimeType: 'application/json',
        },
      },
      resourceServer,
    ),
  );
  let price = 3150;
  app.get('/market-data', (_req, res) => {
    price *= 1 + (Math.random() - 0.5) / 100;
    res.json({ pair: 'ETH/USD', price: Number(price.toFixed(2)), at: new Date().toISOString() });
  });
  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(SERVER_PORT, () => resolve(s));
  });
  return {
    url: `http://localhost:${SERVER_PORT}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export type Purchase =
  | { ok: true; data: { pair: string; price: number }; transaction?: string }
  | { ok: false; reason: string };

/**
 * The agent pays from its pocket with a stock x402 client. With a `guard` (the SDK's pocket guard) the client's scheme
 * signs through `guard.signer`, which checks the pocket before every signature; without one there is no Capweir code
 * on the payment path, and the pocket's cap still holds, because it is enforced on chain.
 */
export function createAgent(agentKey: Hex, guard?: PocketPaymentGuard) {
  const account = privateKeyToAccount(agentKey);
  const scheme = new ExactEvmClient(guard ? guard.signer : account);
  const client = x402Client.fromConfig({ schemes: [{ network: NETWORK, client: scheme }] });
  const fetchWithPayment = wrapFetchWithPayment(fetch, guard ? guard.install(client) : client);
  return {
    address: account.address,
    async buy(url: string): Promise<Purchase> {
      try {
        const response = await fetchWithPayment(url);
        if (response.ok) {
          const data = await response.json();
          const header = response.headers.get('PAYMENT-RESPONSE');
          return { ok: true, data, transaction: header ? decodePaymentResponseHeader(header).transaction : undefined };
        }
        const required = response.headers.get('PAYMENT-REQUIRED');
        const reason = required ? decodePaymentRequiredHeader(required).error : undefined;
        return { ok: false, reason: reason ?? `HTTP ${response.status}` };
      } catch (err) {
        return { ok: false, reason: (err as Error).message };
      }
    },
  };
}
