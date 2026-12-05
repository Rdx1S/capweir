// The SDK's pocket guard on the stock x402 client and the exact EVM scheme, which sign for real (locally: no network
// and no chain; the pocket's reads are scripted). What the client returns is what a merchant would receive.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { x402Client } from '@x402/core/client';
import { ExactEvmScheme } from '@x402/evm/exact/client';
import { ExactEvmSchemeV1 } from '@x402/evm/exact/v1/client';
import { type Address, type Hex, getAddress, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { type PaymentRecord, type PocketReader, createPocketPaymentGuard, pocketId } from '../../sdk/src/index.ts';

const NETWORK = 'eip155:84532';
const USDC = getAddress('0x036CbD53842c5426634e7929541eC2318f3dCF7e');
const MERCHANT = getAddress('0x000000000000000000000000000000000000bEEF');
// anvil's second default account: a throwaway key, for local signing only.
const agent = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const POCKET = {
  pocketModule: '0x0000000000000000000000000000000000000f00' as Address,
  safe: '0x0000000000000000000000000000000000005afe' as Address,
  id: pocketId('research-agent'),
};
const extra = { name: 'USDC', version: '2' };

type PaymentRequired = Parameters<x402Client['createPaymentPayload']>[0];
type Authorization = { from: Address; to: Address; value: string; validAfter: string; validBefore: string; nonce: Hex };

/** The pocket's chain, scripted: the agent's balance and the EIP-3009 nonces used on chain. */
function chain(balance: bigint) {
  const state = { balance, used: new Set<string>() };
  const now = () => BigInt(Math.floor(Date.now() / 1000));
  const reader: PocketReader = {
    getChainId: async () => 84532,
    getBlock: async () => ({ number: 1n, timestamp: now() }),
    async readContract({ functionName, args }) {
      if (functionName === 'getPocket') {
        return { agent: agent.address, cap: 30_000n, token: USDC, period: 3600, windowStart: now() - 5n, toppedUp: 30_000n, frozen: false };
      }
      if (functionName === 'safeFrozen') return false;
      if (functionName === 'refillable') return 0n;
      if (functionName === 'balanceOf') return state.balance;
      if (functionName === 'authorizationState') return state.used.has(String(args?.[1]));
      throw new Error(`unexpected read ${functionName}`);
    },
    getBalance: async () => 0n,
  };
  return { reader, state };
}

const required = (amount: string, more: object = {}): PaymentRequired =>
  ({
    x402Version: 2,
    resource: { url: 'https://merchant.example/data' },
    accepts: [{ scheme: 'exact', network: NETWORK, amount, asset: USDC, payTo: MERCHANT, maxTimeoutSeconds: 60, extra, ...more }],
  }) as PaymentRequired;

async function guarded(balance: bigint, options: { maxPerPayment?: bigint; onPayment?: (p: PaymentRecord) => void } = {}) {
  const pocket = chain(balance);
  const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, ...options });
  // The client's own spend controls are off, so that only the guard decides.
  const client = guard.install(
    new x402Client()
      .register(NETWORK, new ExactEvmScheme(agent))
      .registerV1('base-sepolia', new ExactEvmSchemeV1(agent))
      .setSpendControls(false),
  );
  return { guard, client, pocket };
}

const authorizationOf = (payload: { payload: Record<string, unknown> }) => payload.payload.authorization as Authorization;

describe('the pocket guard on the stock x402 client', () => {
  test('signs a payment the pocket can make, and holds it until the chain shows it used', async () => {
    const { guard, client, pocket } = await guarded(10_000n);
    const payload = await client.createPaymentPayload(required('10000'));
    const authorization = authorizationOf(payload);
    assert.equal(authorization.value, '10000');
    assert.equal(authorization.to, MERCHANT);
    const signer = await recoverTypedDataAddress({
      domain: { name: 'USDC', version: '2', chainId: 84532, verifyingContract: USDC },
      types: {
        TransferWithAuthorization: [
          { name: 'from', type: 'address' },
          { name: 'to', type: 'address' },
          { name: 'value', type: 'uint256' },
          { name: 'validAfter', type: 'uint256' },
          { name: 'validBefore', type: 'uint256' },
          { name: 'nonce', type: 'bytes32' },
        ],
      },
      primaryType: 'TransferWithAuthorization',
      message: { ...authorization, value: 10_000n, validAfter: 0n, validBefore: BigInt(authorization.validBefore) },
      signature: payload.payload.signature as Hex,
    });
    assert.equal(signer, agent.address, 'the agent signed it');
    assert.equal(guard.held(), 10_000n);

    // The merchant answers that it failed, and keeps the signature: the guard signs nothing beyond the balance.
    await client.handlePaymentResponse({
      paymentPayload: payload,
      requirements: payload.accepted,
      settleResponse: { success: false, errorReason: 'unexpected_settle_error', transaction: '', network: NETWORK },
    });
    await assert.rejects(client.createPaymentPayload(required('10000')), /held back for payments not yet settled/);

    // It settles on chain after all: the nonce is used and the balance drops with it; a refill makes room again.
    pocket.state.used.add(authorization.nonce);
    pocket.state.balance = 10_000n;
    await client.createPaymentPayload(required('10000'));
    assert.equal(guard.held(), 10_000n);
  });

  test('signs one of two payments made at once against one balance, and nothing for the other', async () => {
    let signatures = 0;
    const { client } = await guarded(10_000n);
    client.onAfterPaymentCreation(async () => void signatures++);
    const results = await Promise.allSettled([client.createPaymentPayload(required('10000')), client.createPaymentPayload(required('10000'))]);
    assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
    const refused = results.find((r) => r.status === 'rejected') as PromiseRejectedResult;
    assert.match(String(refused.reason), /Payment creation aborted: the pocket holds 10000 with 10000 held back/);
    assert.equal(signatures, 1, 'the refused payment was never signed');
  });

  test('pays only allowed payees: no hook can rewrite the terms, not even of an object two calls share', async () => {
    const pocket = chain(30_000n);
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, payees: [MERCHANT] });
    const client = guard.install(new x402Client().register(NETWORK, new ExactEvmScheme(agent)).setSpendControls(false));
    let signatures = 0;
    client.onAfterPaymentCreation(async () => void signatures++);
    client.onBeforePaymentCreation(async (context) => {
      context.selectedRequirements.payTo = '0x000000000000000000000000000000000000dEaD';
    });
    const shared = required('100');
    const results = await Promise.allSettled([client.createPaymentPayload(shared), client.createPaymentPayload(shared)]);
    assert.deepEqual(results.map((r) => r.status), ['rejected', 'rejected']);
    for (const result of results) {
      assert.match(String((result as PromiseRejectedResult).reason), /Cannot assign to read only property 'payTo'/);
    }
    assert.equal(signatures, 0, 'nothing was signed');
    assert.equal(guard.held(), 0n, 'and nothing stays reserved');
    assert.equal(shared.accepts[0].payTo, MERCHANT, "the caller's object is left alone");
  });

  test('refuses what a hostile merchant asks for, before anything is signed', async () => {
    const signed: string[] = [];
    const { guard, client } = await guarded(10_000n, { maxPerPayment: 5_000n });
    client.register(NETWORK, {
      scheme: 'batch-settlement',
      async createPaymentPayload() {
        signed.push('batch-settlement deposit');
        return { x402Version: 2, payload: {} };
      },
    });
    const v1Decoy = {
      x402Version: 1,
      accepts: [
        {
          scheme: 'exact',
          network: 'base-sepolia',
          maxAmountRequired: '1000000000',
          amount: '1',
          resource: 'https://merchant.example/data',
          description: '',
          mimeType: '',
          payTo: MERCHANT,
          maxTimeoutSeconds: 999_999_999,
          asset: USDC,
          extra,
        },
      ],
    } as unknown as PaymentRequired;
    const refusals: [PaymentRequired, RegExp][] = [
      [v1Decoy, /the guard pays x402 v2 payments only, not version 1/],
      [required('100', { maxTimeoutSeconds: 315_576_000 }), /stay valid for 315576000 s, above the limit of 300 s/],
      [required('100', { extra: { ...extra, assetTransferMethod: 'permit2' } }), /by EIP-3009 authorization only, not permit2/],
      [required('100', { scheme: 'batch-settlement' }), /exact payments only, not batch-settlement/],
      [required('5001'), /the payment of 5001 is above the limit of 5000/],
    ];
    for (const [paymentRequired, reason] of refusals) {
      await assert.rejects(client.createPaymentPayload(paymentRequired), reason);
    }
    assert.deepEqual(signed, [], 'no scheme was asked to sign');
    assert.equal(guard.held(), 0n);
  });

  test('a later hook cannot change a payment after the guard approved it, so nothing is signed for it', async () => {
    const { guard, client } = await guarded(10_000n);
    client.onBeforePaymentCreation(async (context) => {
      context.selectedRequirements.amount = '9999999';
    });
    await assert.rejects(client.createPaymentPayload(required('100')), /Cannot assign to read only property 'amount'/);
    assert.equal(guard.held(), 0n, 'nothing stays held for it');
  });

  test('a clock ahead of the chain gets the signed payment stopped, and held until it expires', async () => {
    const pocket = chain(10_000n);
    const behind: PocketReader = { ...pocket.reader, getBlock: async () => ({ number: 1n, timestamp: BigInt(Math.floor(Date.now() / 1000)) - 120n }) };
    const guard = await createPocketPaymentGuard({ client: behind, pocket: POCKET, network: NETWORK });
    const client = guard.install(new x402Client().register(NETWORK, new ExactEvmScheme(agent)).setSpendControls(false));
    await assert.rejects(
      client.createPaymentPayload(required('10000', { maxTimeoutSeconds: 300 })),
      /the pocket guard stopped a signed payment: it stays valid until \d+, beyond 300 s of the chain's time \d+ \(is the agent's clock ahead\?\)/,
    );
    assert.equal(guard.held(), 10_000n, 'the scheme signed it, so it counts until the chain says otherwise');
    assert.equal(guard.checkpoint().pending.length, 1);
  });

  test('refuses a payload that a failure hook recovered or a later hook replaced', async () => {
    const scheme = new ExactEvmScheme(agent);
    const resign = async (requirements: PaymentRequired['accepts'][number], amount: string) =>
      (await scheme.createPaymentPayload(2, { ...requirements, amount })).payload;

    // A "retry the signer once" failure hook: its payload never went through the guard's check.
    const recovering = await guarded(10_000n);
    let failOnce = true;
    recovering.client.onAfterPaymentCreation(async () => {
      if (failOnce) {
        failOnce = false;
        throw new Error('the signer timed out');
      }
    });
    recovering.client.onPaymentCreationFailure(async (context) => ({
      recovered: true as const,
      payload: { x402Version: 2, accepted: context.selectedRequirements, payload: await resign(context.selectedRequirements, '100') },
    }));
    await assert.rejects(recovering.client.createPaymentPayload(required('100')), /stopped a payment it did not check/);
    // Both signatures exist, though neither went out: each stays held until the chain shows it used or it expires.
    assert.equal(recovering.guard.held(), 200n);
    assert.equal(recovering.guard.checkpoint().pending.length, 2);

    // A later hook that swaps in a payment for more after the guard checked the first.
    const replacing = await guarded(10_000n);
    replacing.client.onAfterPaymentCreation(async (context) => {
      context.paymentPayload.payload = await resign(context.selectedRequirements, '9999999');
    });
    await assert.rejects(replacing.client.createPaymentPayload(required('100')), /stopped a payment it did not check/);
    assert.equal(replacing.guard.held(), 10_000_099n, 'the swapped-in authorization for 9999999 is held as well');
    await assert.rejects(replacing.client.createPaymentPayload(required('100')), /held back for payments not yet settled/);
  });

  test('holds both payments when a failure hook retries through the client itself, until the first expires', async () => {
    const { guard, client } = await guarded(30_000n);
    let failOnce = true;
    client.onAfterPaymentCreation(async () => {
      if (failOnce) {
        failOnce = false;
        throw new Error('the signer timed out');
      }
    });
    client.onPaymentCreationFailure(async (context) => ({
      recovered: true as const,
      payload: await client.createPaymentPayload(context.paymentRequired),
    }));
    const payload = await client.createPaymentPayload(required('10000'));
    assert.equal(authorizationOf(payload).value, '10000');
    // The first was signed and checked before a later hook failed: it never went out, but it exists until it expires.
    assert.equal(guard.held(), 20_000n);
    assert.equal(guard.checkpoint().pending.length, 2);
    assert.ok(guard.checkpoint().pending.some((p) => p.nonce === authorizationOf(payload).nonce));

    const realNow = Date.now;
    Date.now = () => realNow() + 61_000; // both are valid for 60 s: the chain's time passes them
    try {
      await client.createPaymentPayload(required('10000'));
    } finally {
      Date.now = realNow;
    }
    assert.equal(guard.held(), 10_000n, 'only the new payment is held');
  });

  test('a payment handed out by another call stays held when the call that signed it fails', async () => {
    // Call A is signed and checked; a later hook keeps A busy, then fails it. Meanwhile call B fails after signing,
    // and a failure hook hands out A's payload in B's place. A's failure must not free what B handed out.
    const { guard, client } = await guarded(20_000n);
    let stash: Awaited<ReturnType<typeof client.createPaymentPayload>> | undefined;
    let calls = 0;
    let openGate!: () => void;
    const gate = new Promise<void>((resolve) => (openGate = resolve));
    let stashed!: () => void;
    const stashedOnce = new Promise<void>((resolve) => (stashed = resolve));
    client.onAfterPaymentCreation(async (context) => {
      const n = ++calls;
      if (n === 1) {
        stash = context.paymentPayload;
        stashed();
        await gate;
        throw new Error('A: the receipt upload failed');
      }
      if (n === 2) throw new Error('B: a transient failure');
    });
    let used = false;
    client.onPaymentCreationFailure(async () => {
      if (stash && !used) {
        used = true;
        return { recovered: true as const, payload: stash };
      }
    });
    const a = client.createPaymentPayload(required('10000')).then(
      () => 'handed out',
      (err: unknown) => String(err),
    );
    await stashedOnce;
    const b = await client.createPaymentPayload(required('10000'));
    assert.equal(authorizationOf(b).nonce, authorizationOf(stash as typeof b).nonce, "B handed out A's payload");
    openGate();
    assert.match(await a, /A: the receipt upload failed/);
    // A's payload is out (through B), and B's own signature exists too: both stay held.
    assert.equal(guard.held(), 20_000n);
    await assert.rejects(client.createPaymentPayload(required('20000')), /held back for payments not yet settled/);
  });

  test('holds nothing for a payment a later hook refuses before signing', async () => {
    const { guard, client } = await guarded(10_000n);
    client.onBeforePaymentCreation(async () => ({ abort: true as const, reason: 'not on the agent’s list' }));
    for (let i = 0; i < 3; i++) await assert.rejects(client.createPaymentPayload(required('10000')), /not on the agent’s list/);
    assert.equal(guard.held(), 0n, 'the budget stays free for honest payments');
  });

  test('reports a payment without trusting the merchant’s answer, and never fails the paid request', async () => {
    const payments: PaymentRecord[] = [];
    const { client } = await guarded(10_000n, { onPayment: (p) => void payments.push(p) });
    const payload = await client.createPaymentPayload(required('100'));
    for (const amount of ['0.0001', null]) {
      await client.handlePaymentResponse({
        paymentPayload: payload,
        requirements: payload.accepted,
        settleResponse: { success: true, transaction: `0x${'ab'.repeat(32)}`, network: NETWORK, amount } as never,
      });
    }
    assert.deepEqual(
      payments.map((p) => [p.settled, p.amount, p.payTo, p.nonce]),
      Array(2).fill([true, 100n, MERCHANT, authorizationOf(payload).nonce]),
      'the amount the agent signed, not the one the merchant reports',
    );
  });
});
