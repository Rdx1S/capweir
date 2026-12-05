// The SDK's pocket guard on the stock x402 client and the exact EVM scheme, which sign for real (locally: no network
// and no chain; the pocket's reads are scripted). The scheme signs through `guard.signer`; what the client returns is
// what a merchant would receive.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { x402Client } from '@x402/core/client';
import { ExactEvmScheme } from '@x402/evm/exact/client';
import { ExactEvmSchemeV1 } from '@x402/evm/exact/v1/client';
import { type Address, type Hex, domainSeparator, getAddress, recoverTypedDataAddress } from 'viem';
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

/** The pocket's chain, scripted: the agent's balance, the EIP-3009 nonces used on chain, and the chain's clock. */
function chain(balance: bigint, clockOffset = 0n) {
  const state = { balance, used: new Set<string>() };
  const now = () => BigInt(Math.floor(Date.now() / 1000)) + clockOffset;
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
      if (functionName === 'DOMAIN_SEPARATOR') return domainSeparator({ domain: { ...extra, chainId: 84532, verifyingContract: USDC } });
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

async function guarded(
  balance: bigint,
  options: { maxPerPayment?: bigint; payees?: Address[]; onPayment?: (p: PaymentRecord) => void; clockOffset?: bigint } = {},
) {
  const { clockOffset, ...rest } = options;
  const pocket = chain(balance, clockOffset);
  const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, signer: agent, ...rest });
  // Every scheme the agent pays with gets the guard's signer, never the key. The client's own spend controls are
  // off, so that only the guard decides.
  const scheme = new ExactEvmScheme(guard.signer);
  const client = guard.install(
    new x402Client().register(NETWORK, scheme).registerV1('base-sepolia', new ExactEvmSchemeV1(guard.signer)).setSpendControls(false),
  );
  return { guard, client, pocket, scheme };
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
    assert.equal(signer, agent.address, 'the agent signed it, through the guard');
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
    const { guard, client } = await guarded(10_000n);
    const results = await Promise.allSettled([client.createPaymentPayload(required('10000')), client.createPaymentPayload(required('10000'))]);
    assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
    const refused = results.find((r) => r.status === 'rejected') as PromiseRejectedResult;
    assert.match(String(refused.reason), /the pocket guard will not sign this payment: the pocket holds 10000 with 10000 held back/);
    assert.equal(guard.held(), 10_000n, 'one signature, one hold');
  });

  test('checks what is signed, so a hook that rewrites the terms cannot pay outside the limits', async () => {
    const { guard, client } = await guarded(30_000n, { payees: [MERCHANT] });
    client.onBeforePaymentCreation(async (context) => {
      context.selectedRequirements.payTo = '0x000000000000000000000000000000000000dEaD';
    });
    await assert.rejects(client.createPaymentPayload(required('100')), /the payee 0x000000000000000000000000000000000000dEaD is not allowed/);
    const { guard: other, client: rewritten } = await guarded(10_000n);
    rewritten.onBeforePaymentCreation(async (context) => {
      context.selectedRequirements.amount = '9999999';
    });
    await assert.rejects(rewritten.createPaymentPayload(required('100')), /the payment of 9999999 is above its cap of 30000/);
    assert.equal(guard.held() + other.held(), 0n, 'nothing was signed');
  });

  test('refuses what a hostile merchant asks for, before anything is signed', async () => {
    const { guard, client } = await guarded(10_000n, { maxPerPayment: 5_000n });
    // x402 v1 signs maxAmountRequired, whatever `amount` says: the guard sees the value signed.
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
          maxTimeoutSeconds: 60,
          asset: USDC,
          extra,
        },
      ],
    } as unknown as PaymentRequired;
    const refusals: [PaymentRequired, RegExp][] = [
      [v1Decoy, /the payment of 1000000000 is above the limit of 5000/],
      [required('100', { maxTimeoutSeconds: 315_576_000 }), /beyond 300 s of the chain's time/],
      [required('100', { extra: { ...extra, assetTransferMethod: 'permit2' } }), /EIP-3009 transfer authorizations only, not PermitWitnessTransferFrom/],
      [required('100', { extra: { name: 'Fake Coin', version: '2' } }), /EIP-712 domain \(Fake Coin, version 2\) is not the token’s/],
      [required('5001'), /the payment of 5001 is above the limit of 5000/],
    ];
    for (const [paymentRequired, reason] of refusals) {
      await assert.rejects(client.createPaymentPayload(paymentRequired), reason);
    }
    assert.equal(guard.held(), 0n, 'nothing was signed');
  });

  test('a clock ahead of the chain gets payments refused before they are signed', async () => {
    const { guard, client } = await guarded(10_000n, { clockOffset: -120n });
    await assert.rejects(
      client.createPaymentPayload(required('10000', { maxTimeoutSeconds: 300 })),
      /it would stay valid until \d+, beyond 300 s of the chain's time \d+ \(is the agent's clock ahead\?\)/,
    );
    assert.equal(guard.held(), 0n);
  });

  test('code that calls the scheme directly signs through the guard too', async () => {
    const { guard, scheme } = await guarded(10_000n);
    const requirements = required('9999999').accepts[0];
    await assert.rejects(scheme.createPaymentPayload(2, requirements), /the pocket guard will not sign this payment/);
    await scheme.createPaymentPayload(2, required('10000').accepts[0]);
    assert.equal(guard.held(), 10_000n);
  });

  test('a recovery hook that signs again, or retries through the client, is held like any signature', async () => {
    const { guard, client } = await guarded(30_000n);
    let failOnce = true;
    client.onAfterPaymentCreation(async () => {
      if (failOnce) {
        failOnce = false;
        throw new Error('the receipt upload failed');
      }
    });
    client.onPaymentCreationFailure(async (context) => ({
      recovered: true as const,
      payload: await client.createPaymentPayload(context.paymentRequired),
    }));
    const payload = await client.createPaymentPayload(required('10000'));
    assert.equal(authorizationOf(payload).value, '10000');
    // The first was signed before a later hook failed: it never went out, but it exists until it expires.
    assert.equal(guard.held(), 20_000n);
    assert.equal(guard.checkpoint().pending.length, 2);
    const realNow = Date.now;
    Date.now = () => realNow() + 61_000; // both are valid for 60 s: the chain's time passes them
    try {
      await client.createPaymentPayload(required('10000'));
    } finally {
      Date.now = realNow;
    }
    assert.equal(guard.held(), 10_000n, 'only the new payment is held');
  });

  test('a payload handed out by another call never escapes the budget', async () => {
    // Call A is signed; a later hook keeps A busy, then fails it. Meanwhile call B fails after signing, and a failure
    // hook hands out A's payload in B's place. Both signatures stay held until the chain clears them.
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
    assert.equal(guard.held(), 20_000n);
    await assert.rejects(client.createPaymentPayload(required('20000')), /held back for payments not yet settled/);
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
