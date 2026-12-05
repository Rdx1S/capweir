// The pocket helpers: the x402 guard against a pocket whose state the test controls, then readPocket against the
// real PocketModule on anvil (skipped without anvil or without `forge build` in contracts/).
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { after, before, describe, test } from 'node:test';
import {
  type Address,
  type Hex,
  createPublicClient,
  createTestClient,
  createWalletClient,
  getAddress,
  http,
  parseAbi,
  parseUnits,
  publicActions,
  zeroAddress,
  zeroHash,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  type PaymentPayloadLike,
  type PaymentRecord,
  type PaymentRequirementsLike,
  type PendingPayment,
  type PocketPaymentGuard,
  type PocketReader,
  createPocketPaymentGuard,
  freezePocketCall,
  pocketId,
  readPocket,
} from '../src/index.ts';

const NETWORK = 'eip155:8453';
const TOKEN = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' as Address;
const AGENT = '0x00000000000000000000000000000000000a6e47' as Address;
const MERCHANT = getAddress('0x000000000000000000000000000000000000beef');
const POCKET = {
  pocketModule: '0x0000000000000000000000000000000000000f00' as Address,
  safe: '0x0000000000000000000000000000000000005afe' as Address,
  id: pocketId('research-agent'),
};
const V2 = { x402Version: 2 };

interface PocketFake {
  balance: bigint;
  cap?: bigint;
  frozen?: boolean;
  safeFrozen?: boolean;
  refillable?: bigint;
  windowStart?: bigint;
  agent?: Address;
  token?: Address;
  chainId?: number;
  /** EIP-3009 nonces the chain has seen used. */
  used?: Set<string>;
  /** The token has no authorizationState. */
  noEip3009?: boolean;
  /** authorizationState reads fail. */
  nonceReadsFail?: boolean;
}

/** A pocket whose state the test sets; the reader answers the reads the guard makes. */
function fakePocket(state: PocketFake) {
  let now = BigInt(Math.floor(Date.now() / 1000)); // signed payments expire by the wall clock
  let block = 100n;
  const reader: PocketReader = {
    getChainId: async () => state.chainId ?? 8453,
    async getBlock() {
      return { number: block, timestamp: now };
    },
    async readContract({ functionName, args }) {
      if (functionName === 'getPocket') {
        return {
          agent: state.agent ?? AGENT,
          cap: state.cap ?? 30_000n,
          token: state.token ?? TOKEN,
          period: 15,
          windowStart: state.windowStart ?? now - 5n,
          toppedUp: 30_000n,
          frozen: state.frozen ?? false,
        };
      }
      if (functionName === 'safeFrozen') return state.safeFrozen ?? false;
      if (functionName === 'refillable') return state.refillable ?? 0n;
      if (functionName === 'balanceOf') return state.balance;
      if (functionName === 'authorizationState') {
        if (state.noEip3009) throw new Error('execution reverted');
        if (state.nonceReadsFail && args?.[1] !== zeroHash) throw new Error('too many requests');
        return state.used?.has(String(args?.[1])) ?? false;
      }
      throw new Error(`unexpected read ${functionName}`);
    },
    async getBalance() {
      return 0n;
    },
  };
  return {
    reader,
    state,
    tick: (seconds: bigint) => (now += seconds),
    setBlock: (number: bigint) => (block = number),
  };
}

const requirement = (overrides: Partial<PaymentRequirementsLike> = {}): PaymentRequirementsLike => ({
  scheme: 'exact',
  network: NETWORK,
  asset: TOKEN.toLowerCase(),
  amount: '10000',
  payTo: MERCHANT,
  maxTimeoutSeconds: 60,
  extra: { name: 'USD Coin', version: '2' },
  ...overrides,
});

let nonces = 0;
/** The payload the exact EVM scheme signs for `r`, with `changes` to its authorization. */
const signedFor = (r: PaymentRequirementsLike, changes: Record<string, string> = {}): PaymentPayloadLike => ({
  x402Version: 2,
  accepted: r,
  payload: {
    authorization: {
      from: AGENT,
      to: getAddress(r.payTo),
      value: r.amount,
      validAfter: '0',
      validBefore: String(Math.floor(Date.now() / 1000) + r.maxTimeoutSeconds),
      nonce: `0x${(++nonces).toString(16).padStart(64, '0')}`,
      ...changes,
    },
    signature: '0x',
  },
});

/** Approves `r`, then reports it signed, as the x402 client does around the scheme: the payload, or the refusal. */
async function pay(guard: PocketPaymentGuard, r: PaymentRequirementsLike, changes?: Record<string, string>) {
  const verdict = await guard.beforePayment({ paymentRequired: V2, selectedRequirements: r });
  if (verdict) return verdict;
  const paymentPayload = signedFor(r, changes);
  await guard.afterPaymentCreation({ paymentRequired: V2, selectedRequirements: r, paymentPayload });
  return paymentPayload;
}
const reasonOf = (result: unknown) => String((result as { reason?: string }).reason);

describe('the pocket payment guard', () => {
  test('keeps only the requirements this pocket may pay, and explains when none qualifies', async () => {
    const { reader } = fakePocket({ balance: 30_000n });
    const guard = await createPocketPaymentGuard({
      client: reader,
      pocket: POCKET,
      network: NETWORK,
      maxPerPayment: 20_000n,
      payees: [MERCHANT],
    });
    assert.equal(guard.pocket.token, TOKEN);
    const ok = requirement();
    const refused: [PaymentRequirementsLike, string][] = [
      [requirement({ network: 'eip155:1' }), 'the payment is on eip155:1, the pocket on eip155:8453'],
      [requirement({ asset: '0x0000000000000000000000000000000000000001' }), 'the pocket holds 0x8335'],
      [requirement({ amount: '20001' }), 'the payment of 20001 is above the limit of 20000'],
      [requirement({ payTo: '0x0000000000000000000000000000000000000002' }), 'is not allowed'],
      [requirement({ amount: 'lots' }), 'the payment has no amount'],
      [requirement({ amount: '0' }), 'the payment has no amount'],
      // Signed as 10000 but not the string reserved: refused before signing, so no signature is made to refuse later.
      [requirement({ amount: '010000' }), 'the payment has no amount'],
      [requirement({ scheme: 'batch-settlement' }), 'the guard pays exact payments only, not batch-settlement'],
      [requirement({ extra: { assetTransferMethod: 'permit2' } }), 'the guard pays by EIP-3009 authorization only, not permit2'],
      [requirement({ maxTimeoutSeconds: 315_576_000 }), 'the payment would stay valid for 315576000 s, above the limit of 300 s'],
    ];
    assert.deepEqual(guard.policy(2, [ok, ...refused.map(([r]) => r)]), [ok]);
    const others = refused.map(([r]) => r);
    assert.deepEqual(guard.policy(2, others), others, 'none qualifies: all kept, for beforePayment to explain');
    assert.deepEqual(guard.policy(1, [ok]), [ok], 'x402 v1: kept, for beforePayment to refuse');
    for (const [r, reason] of refused) {
      const verdict = await guard.beforePayment({ paymentRequired: V2, selectedRequirements: r });
      assert.ok(String(verdict?.reason).includes(reason), `${verdict?.reason} should say ${reason}`);
    }
    assert.deepEqual(await guard.beforePayment({ paymentRequired: { x402Version: 1 }, selectedRequirements: ok }), {
      abort: true,
      reason: 'the guard pays x402 v2 payments only, not version 1',
    });
    assert.equal(guard.held(), 0n, 'nothing refused is held');
  });

  test('checks the chain it reads, the token it pays in and the pocket it pays from', async () => {
    const pocket = fakePocket({ balance: 30_000n, chainId: 1 });
    await assert.rejects(
      createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK }),
      /reads chain 1, but the guard is for eip155:8453/,
    );
    pocket.state.chainId = 8453;
    pocket.state.noEip3009 = true;
    await assert.rejects(
      createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK }),
      /does not answer EIP-3009 authorizationState/,
    );
    pocket.state.noEip3009 = false;
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    pocket.state.token = '0x0000000000000000000000000000000000000001';
    assert.match(reasonOf(await pay(guard, requirement())), /changed its agent or token/);
    pocket.state.token = TOKEN;
    pocket.state.agent = '0x0000000000000000000000000000000000000002';
    assert.deepEqual(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }), {
      abort: true,
      reason: 'the pocket changed its agent or token since the guard was made: make a new guard',
    });
  });

  test('signs nothing while the pocket is frozen or short, and says when it can pay again', async () => {
    const pocket = fakePocket({ balance: 30_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    const ask = (r = requirement()) => guard.beforePayment({ paymentRequired: V2, selectedRequirements: r });
    const first = requirement();
    assert.equal(await ask(first), undefined);
    assert.equal(guard.held(), 10_000n, 'approval reserves the payment before it is signed');
    await guard.afterPaymentFailure({ paymentRequired: V2, selectedRequirements: first });
    assert.equal(guard.held(), 0n, 'and a payment that is not signed is released');

    pocket.state.balance = 4_000n;
    assert.deepEqual(await ask(), {
      abort: true,
      reason: 'the pocket holds 4000, the payment needs 10000; the next window opens in 10 s',
    });
    pocket.state.refillable = 26_000n;
    assert.match(String((await ask())?.reason), /a refill of 26000 is due now$/);

    pocket.state.safeFrozen = true;
    assert.deepEqual(await ask(), {
      abort: true,
      reason: 'the pocket is frozen: no payment until the vault owners unfreeze it',
    });
  });

  test('refuses at once what no refill can cover, and can wait for a refill below the cap', async () => {
    const pocket = fakePocket({ balance: 0n });
    const guard = await createPocketPaymentGuard({
      client: pocket.reader,
      pocket: POCKET,
      network: NETWORK,
      waitForRefillMs: 2_000,
      pollMs: 50,
    });
    let started = Date.now();
    const aboveCap = await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement({ amount: '40000' }) });
    assert.equal(aboveCap?.reason, 'the pocket holds 0, and the payment of 40000 is above its cap of 30000, which no refill exceeds');
    assert.ok(Date.now() - started < 500, 'no wait for what no refill can cover');

    setTimeout(() => {
      pocket.state.balance = 30_000n; // the keeper's refill lands
    }, 100);
    started = Date.now();
    assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }), undefined);
    assert.ok(Date.now() - started < 1_000);

    pocket.state.balance = 0n;
    const gaveUp = await createPocketPaymentGuard({
      client: pocket.reader,
      pocket: POCKET,
      network: NETWORK,
      waitForRefillMs: 100,
      pollMs: 1,
    });
    assert.ok((await gaveUp.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }))?.abort);
  });

  test('holds each signed payment until the chain shows it used or expired', async () => {
    const pocket = fakePocket({ balance: 10_000n, used: new Set() });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });

    // Two payments at once against one balance: one is reserved, the other refused before anything is signed.
    const results = await Promise.all([pay(guard, requirement()), pay(guard, requirement())]);
    const refused = results.find((r) => 'abort' in r);
    assert.match(reasonOf(refused), /the pocket holds 10000 with 10000 held back for payments not yet settled/);
    const paid = results.find((r) => !('abort' in r)) as PaymentPayloadLike;
    assert.equal(guard.held(), 10_000n);

    // The merchant keeps the signed payment and says it failed: it stays held, so nothing more is signed.
    await guard.afterPayment({ paymentPayload: paid, requirements: paid.accepted, settleResponse: { success: false, errorReason: 'oops' } });
    assert.match(reasonOf(await pay(guard, requirement())), /with 10000 held back/);

    // It settles later, after a refill: the nonce is used and the balance shows it, so the hold clears.
    pocket.state.used?.add((paid.payload.authorization as { nonce: string }).nonce);
    pocket.state.balance = 20_000n;
    await pay(guard, requirement());
    assert.equal(guard.held(), 10_000n, 'only the new payment is held');

    // One the merchant never settles stops counting once the chain passes its validBefore, even while the nonce
    // reads fail: expiry needs no read.
    pocket.state.balance = 10_000n;
    assert.match(reasonOf(await pay(guard, requirement())), /held back for payments not yet settled/);
    pocket.tick(120n);
    pocket.state.nonceReadsFail = true;
    assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }), undefined);
    assert.equal(guard.held(), 10_000n, 'only the reservation just made');
  });

  test('never reads the pocket at a block before one it has seen', async () => {
    // P1 settles at block 101; a lagging node then answers with block 100, where the balance still holds P1's funds.
    const pocket = fakePocket({ balance: 10_000n, used: new Set() });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    const p1 = (await pay(guard, requirement())) as PaymentPayloadLike;
    const balanceAt = new Map([[100n, 10_000n], [101n, 0n]]);
    const usedAt = (block: bigint) => block >= 101n;
    const reads: bigint[] = [];
    const lagging: PocketReader = {
      ...pocket.reader,
      async readContract(args) {
        if (args.blockNumber !== undefined) reads.push(args.blockNumber);
        if (args.functionName === 'balanceOf') return balanceAt.get(args.blockNumber ?? 101n);
        if (args.functionName === 'authorizationState' && args.args?.[1] !== zeroHash) return usedAt(args.blockNumber ?? 101n);
        return pocket.reader.readContract(args);
      },
    };
    const behind = await createPocketPaymentGuard({
      client: lagging,
      pocket: POCKET,
      network: NETWORK,
      checkpoint: guard.checkpoint(),
    });
    pocket.setBlock(101n);
    assert.match(String((await behind.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }))?.reason), /holds 0/);
    assert.equal(behind.held(), 0n, 'P1 settled');
    pocket.setBlock(100n); // the lagging node
    const verdict = await behind.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() });
    assert.match(String(verdict?.reason), /holds 0/, 'read at block 101 again, not 100');
    assert.equal(reads.at(-1), 101n);
    assert.ok(p1);
  });

  test('carries what it holds over to a new guard, and caps how many payments are outstanding', async () => {
    const pocket = fakePocket({ balance: 100_000n, cap: 100_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, maxPending: 2 });
    await pay(guard, requirement());
    await pay(guard, requirement());
    assert.match(reasonOf(await pay(guard, requirement())), /2 payments are not settled yet, the most the guard lets out at once/);
    const checkpoint = guard.checkpoint();
    assert.deepEqual(checkpoint.pending.map((p) => [p.amount, p.payTo]), [[10_000n, MERCHANT], [10_000n, MERCHANT]]);
    assert.equal(checkpoint.block.number, 100n);

    pocket.state.balance = 20_000n;
    // Kept as JSON across the restart: bigints written as decimal strings.
    const saved = JSON.parse(JSON.stringify(checkpoint, (_, value) => (typeof value === 'bigint' ? value.toString() : value)));
    const restarted = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, checkpoint: saved });
    assert.equal(restarted.held(), 20_000n);
    assert.match(reasonOf(await pay(restarted, requirement())), /with 20000 held back/);

    const [entry] = checkpoint.pending;
    for (const [pending, error] of [
      [[{ ...entry, nonce: '0x12' }], /not 32 bytes/],
      [[{ ...entry, amount: -20_000n }], /not a whole number/],
      [[{ ...entry, amount: '' }], /not a whole number/],
      [[{ ...entry, amount: '0x10' }], /not a whole number/],
      [[{ ...entry, amount: 0n }], /has no amount/],
      [[entry, entry], /appears twice/],
    ] as const) {
      await assert.rejects(
        createPocketPaymentGuard({
          client: pocket.reader,
          pocket: POCKET,
          network: NETWORK,
          checkpoint: { ...checkpoint, pending: pending as unknown as PendingPayment[] },
        }),
        error,
      );
    }
  });

  test('lets a payee hold only a few payments that are not settled', async () => {
    const pocket = fakePocket({ balance: 100_000n, cap: 100_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, maxPendingPerPayee: 2 });
    await pay(guard, requirement({ amount: '1' }));
    await pay(guard, requirement({ amount: '1' }));
    assert.match(
      reasonOf(await pay(guard, requirement({ amount: '1' }))),
      new RegExp(`2 payments to ${MERCHANT} are not settled yet, the most the guard lets out to one payee`),
    );
    const other = getAddress('0x000000000000000000000000000000000000cafe');
    assert.equal(((await pay(guard, requirement({ payTo: other }))) as PaymentPayloadLike).x402Version, 2, 'another payee is paid');
  });

  test('stops a signed payment that is not the one approved, and holds what was signed until the chain clears it', async () => {
    const far = String(Math.floor(Date.now() / 1000) + 315_576_000);
    // What stays held: an authorization of the agent's by its signed amount and nonce; anything else, the reservation.
    const tampered: [Record<string, string>, RegExp, bigint, 'nonce' | 'reservation'][] = [
      [{ value: '9999999' }, /it moves 9999999, not the approved 10000/, 9_999_999n, 'nonce'],
      [{ to: '0x0000000000000000000000000000000000000002' }, /it pays 0x0000000000000000000000000000000000000002/, 10_000n, 'nonce'],
      [{ validBefore: far }, /beyond 300 s of the chain's time \d+ \(is the agent's clock ahead\?\)/, 10_000n, 'nonce'],
      [{ from: '0x0000000000000000000000000000000000000003' }, /not the pocket’s agent/, 10_000n, 'reservation'],
      [{ nonce: '0x1234' }, /no 32-byte nonce/, 10_000n, 'reservation'],
    ];
    for (const [changes, reason, kept, how] of tampered) {
      const pocket = fakePocket({ balance: 30_000n, used: new Set() });
      const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
      await assert.rejects(pay(guard, requirement(), changes), reason);
      assert.equal(guard.held(), kept, `${JSON.stringify(changes)}: what was signed stays held, since the signature exists`);
      const checkpoint = guard.checkpoint();
      assert.equal(how === 'nonce' ? checkpoint.pending.length : checkpoint.reserved.length, 1);
    }

    // Held until the chain shows the authorization used...
    const pocket = fakePocket({ balance: 30_000n, used: new Set() });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    await assert.rejects(pay(guard, requirement(), { value: '9999999' }), /it moves 9999999/);
    assert.match(reasonOf(await pay(guard, requirement())), /with 9999999 held back/);
    pocket.state.used?.add(guard.checkpoint().pending[0].nonce);
    assert.equal(((await pay(guard, requirement())) as PaymentPayloadLike).x402Version, 2);
    assert.equal(guard.held(), 10_000n);
    // ...or it expires by the chain's time; a reservation without a readable authorization, by the wall clock.
    await assert.rejects(pay(guard, requirement(), { nonce: '0x1234' }), /no 32-byte nonce/);
    assert.equal(guard.held(), 20_000n);
    pocket.tick(61n);
    const realNow = Date.now;
    Date.now = () => realNow() + 361_000;
    try {
      assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }), undefined);
    } finally {
      Date.now = realNow;
    }
    assert.equal(guard.held(), 10_000n, 'both cleared; the new reservation remains');

    // A permit2 payload, or one for terms the guard never reserved, is refused; what it may hold stays held.
    const fresh = await createPocketPaymentGuard({ client: fakePocket({ balance: 30_000n }).reader, pocket: POCKET, network: NETWORK });
    const r = requirement();
    assert.equal(await fresh.beforePayment({ paymentRequired: V2, selectedRequirements: r }), undefined);
    const permit2: PaymentPayloadLike = {
      x402Version: 2,
      accepted: { ...r, extra: { assetTransferMethod: 'permit2' } },
      payload: { permit2Authorization: {}, signature: '0x' },
    };
    await assert.rejects(
      fresh.afterPaymentCreation({ paymentRequired: V2, selectedRequirements: r, paymentPayload: permit2 }),
      /not an EIP-3009/,
    );
    assert.equal(fresh.held(), 10_000n, 'the reservation stays: a permit2 signature may exist');
    assert.equal(await fresh.afterPaymentFailure({ paymentRequired: V2, selectedRequirements: r }), undefined);
    assert.equal(fresh.held(), 10_000n, 'and no failure hook releases it');
    const unapproved = requirement();
    await assert.rejects(
      fresh.afterPaymentCreation({ paymentRequired: V2, selectedRequirements: unapproved, paymentPayload: signedFor(unapproved) }),
      /reserved no such payment/,
    );
    assert.equal(fresh.held(), 20_000n, 'an authorization signed without a reservation is held too');
    const again = requirement();
    assert.equal(await fresh.beforePayment({ paymentRequired: V2, selectedRequirements: again }), undefined);
    const once = signedFor(again);
    await fresh.afterPaymentCreation({ paymentRequired: V2, selectedRequirements: again, paymentPayload: once });
    await assert.rejects(
      fresh.afterPaymentCreation({ paymentRequired: V2, selectedRequirements: again, paymentPayload: once }),
      /reserved no such payment/,
    );
    assert.equal(fresh.held(), 30_000n, 'a nonce is held once');
  });

  test('a clock ahead of the chain gets payments refused, and what was signed stays held', async () => {
    const pocket = fakePocket({ balance: 30_000n, used: new Set() });
    pocket.tick(-120n); // the chain's time is two minutes behind the agent's clock
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    await assert.rejects(pay(guard, requirement({ maxTimeoutSeconds: 300 })), /is the agent's clock ahead\?/);
    assert.equal(guard.held(), 10_000n);
    assert.equal(guard.checkpoint().pending.length, 1);
  });

  test('reports each payment, whatever the merchant answers, never throws, and counts payments it did not check', async () => {
    const { reader } = fakePocket({ balance: 30_000n });
    const payments: PaymentRecord[] = [];
    const guard = await createPocketPaymentGuard({
      client: reader,
      pocket: POCKET,
      network: NETWORK,
      onPayment: (p) => {
        payments.push(p);
      },
    });
    const tx = `0x${'ab'.repeat(32)}` as Hex;
    const paid = signedFor(requirement());
    const nonce = (paid.payload.authorization as { nonce: Hex }).nonce;
    await guard.afterPayment({ paymentPayload: paid, requirements: requirement(), settleResponse: { success: true, transaction: tx } });
    assert.equal(guard.held(), 10_000n, 'a payment the guard did not check counts until the chain shows it');
    const hostile = { success: false, transaction: 'not a hash', errorReason: 'invalid_exact_evm_insufficient_balance', amount: '0.0001' };
    const seven = signedFor(requirement({ amount: '7' }));
    await guard.afterPayment({ paymentPayload: seven, requirements: requirement({ amount: '7' }), settleResponse: hostile });
    await guard.afterPayment({
      paymentPayload: { x402Version: 2, accepted: requirement(), payload: { authorization: null } },
      requirements: requirement({ amount: 'nonsense', payTo: 'nowhere' }),
      settleResponse: { success: true, amount: null } as never,
    });
    assert.deepEqual(payments.slice(0, 2), [
      { settled: true, amount: 10_000n, payTo: MERCHANT, asset: TOKEN, network: NETWORK, nonce, transaction: tx, reason: undefined },
      {
        settled: false,
        amount: 7n,
        payTo: MERCHANT,
        asset: TOKEN,
        network: NETWORK,
        nonce: (seven.payload.authorization as { nonce: Hex }).nonce,
        transaction: undefined,
        reason: 'invalid_exact_evm_insufficient_balance',
      },
    ]);
    assert.equal(payments[2]?.amount, 0n, 'a malformed record is still reported, and nothing throws');

    for (const onPayment of [
      () => {
        throw new Error('the dashboard is down');
      },
      async () => {
        throw new Error('the dashboard is down');
      },
    ]) {
      const quiet = await createPocketPaymentGuard({ client: reader, pocket: POCKET, network: NETWORK, onPayment });
      await quiet.afterPayment({ paymentPayload: paid, requirements: requirement(), settleResponse: { success: true, transaction: tx } });
    }
  });

  test('installs its policy and hooks once, and refuses payloads it did not check', async () => {
    const { reader } = fakePocket({ balance: 30_000n });
    const guard = await createPocketPaymentGuard({ client: reader, pocket: POCKET, network: NETWORK });
    const registered: string[] = [];
    const hooks = new Map<unknown, string>([
      [guard.policy, 'policy'],
      [guard.beforePayment, 'before'],
      [guard.afterPaymentCreation, 'created'],
      [guard.afterPaymentFailure, 'failed'],
      [guard.afterPayment, 'response'],
    ]);
    let next: () => PaymentPayloadLike = () => signedFor(requirement());
    const client = {
      registerPolicy: (policy: unknown) => (registered.push(hooks.get(policy) ?? '?'), client),
      onBeforePaymentCreation: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      onAfterPaymentCreation: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      onPaymentCreationFailure: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      onPaymentResponse: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      createPaymentPayload: async (_paymentRequired: never): Promise<PaymentPayloadLike> => next(),
    };
    assert.equal(guard.install(client), client);
    assert.deepEqual(registered, ['policy', 'before', 'created', 'failed', 'response']);
    assert.equal(guard.install(client), client);
    assert.equal(registered.length, 5, 'installed once');
    const another = await createPocketPaymentGuard({ client: reader, pocket: POCKET, network: NETWORK });
    assert.throws(() => another.install(client), /another pocket guard is installed/);

    // A client whose hooks never ran (as when a failure hook recovers): its payload is refused, and the agent's
    // authorization in it is held, since it exists.
    await assert.rejects(client.createPaymentPayload(V2 as never), /stopped a payment it did not check/);
    assert.equal(guard.held(), 10_000n);
    next = () => {
      throw new Error('the signer timed out');
    };
    await assert.rejects(client.createPaymentPayload(V2 as never), /the signer timed out/);
    assert.equal(guard.held(), 10_000n);

    // On an x402Client that already runs an afterPaymentCreation hook, the guard's would come second.
    const late = await createPocketPaymentGuard({ client: reader, pocket: POCKET, network: NETWORK });
    const busy = { ...client, afterPaymentCreationHooks: [async () => {}] };
    delete (busy as Record<symbol, unknown>)[Symbol.for('pq-vault.pocket-guard')];
    assert.throws(
      () => late.install(busy as unknown as typeof client),
      /install the pocket guard before registering other afterPaymentCreation hooks/,
    );
  });

  test('checks its options and the checkpoint it is given', async () => {
    const pocket = fakePocket({ balance: 30_000n });
    const base = { client: pocket.reader, pocket: POCKET, network: NETWORK };
    await assert.rejects(createPocketPaymentGuard({ ...base, waitForRefillMs: Number.NaN }), /waitForRefillMs must be/);
    await assert.rejects(createPocketPaymentGuard({ ...base, waitForRefillMs: -1 }), /waitForRefillMs must be/);
    await assert.rejects(createPocketPaymentGuard({ ...base, pollMs: Number.NaN }), /pollMs must be/);
    await assert.rejects(createPocketPaymentGuard({ ...base, pollMs: 0 }), /pollMs must be/);

    const guard = await createPocketPaymentGuard(base);
    await pay(guard, requirement());
    const checkpoint = guard.checkpoint();
    for (const [changed, error] of [
      [{ network: 'eip155:1' }, /another pocket or network/],
      [{ pocket: { ...POCKET, safe: '0x0000000000000000000000000000000000000bad' } }, /another pocket or network/],
      [{ pocket: { ...POCKET, id: pocketId('trading-agent') } }, /another pocket or network/],
      [{ agent: '0x0000000000000000000000000000000000000bad' }, /the pocket's agent is now/],
      [{ reserved: [{ amount: 1n, payTo: MERCHANT, until: Number.NaN }] }, /not a time in milliseconds/],
      [{ reserved: [{ amount: 0n, payTo: MERCHANT, until: 1 }] }, /a reserved payment has no amount/],
      [{ reserved: undefined }, /lists no pending and reserved payments/],
    ] as const) {
      await assert.rejects(createPocketPaymentGuard({ ...base, checkpoint: { ...checkpoint, ...changed } as never }), error);
    }
  });

  test('a checkpoint taken while a payment is being signed holds that payment in the next guard', async () => {
    const pocket = fakePocket({ balance: 20_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    const r = requirement();
    assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: r }), undefined); // signing...
    const checkpoint = guard.checkpoint();
    assert.equal(checkpoint.pending.length, 0);
    assert.equal(checkpoint.reserved.length, 1);
    assert.ok(checkpoint.reserved[0].until >= Date.now() + 359_000, 'held as long as a payment signed now could live');
    const saved = JSON.parse(JSON.stringify(checkpoint, (_, value) => (typeof value === 'bigint' ? value.toString() : value)));
    const restarted = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, checkpoint: saved });
    assert.equal(restarted.held(), 10_000n);
    assert.match(reasonOf(await pay(restarted, requirement({ amount: '20000' }))), /with 10000 held back/);
  });

  test('refuses a pocket that does not exist, or one of native coin, at once', async () => {
    const reader = (token: Address, agent: Address): PocketReader => ({
      getChainId: async () => 8453,
      getBlock: async () => ({ number: 1n, timestamp: 1n }),
      readContract: async ({ functionName }) =>
        functionName === 'getPocket'
          ? { agent, cap: 0n, token, period: 0, windowStart: 0n, toppedUp: 0n, frozen: false }
          : functionName === 'safeFrozen'
            ? false
            : 0n,
      getBalance: async () => 0n,
    });
    await assert.rejects(readPocket(reader(zeroAddress, zeroAddress), POCKET), /has no pocket/);
    await assert.rejects(
      createPocketPaymentGuard({ client: reader(zeroAddress, AGENT), pocket: POCKET, network: NETWORK }),
      /native coin/,
    );
    const pocket = fakePocket({ balance: 0n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, waitForRefillMs: 2_000 });
    pocket.state.agent = zeroAddress; // the vault removed the pocket
    const started = Date.now();
    assert.match(String((await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }))?.reason), /has no pocket/);
    assert.ok(Date.now() - started < 500, 'no wait for a pocket that is gone');
  });

  test('tries a read pinned to a block once more before giving up', async () => {
    const pocket = fakePocket({ balance: 30_000n });
    let failures = 1;
    const flaky: PocketReader = {
      ...pocket.reader,
      async readContract(args) {
        if (args.functionName === 'refillable' && failures-- > 0) throw new Error('header not found');
        return pocket.reader.readContract(args);
      },
    };
    assert.equal((await readPocket(flaky, POCKET)).balance, 30_000n);
    failures = 2;
    await assert.rejects(readPocket(flaky, POCKET), /header not found/);
  });
});

// ---------------------------------------------------------------------------------------------------------------

const ARTIFACTS = new URL('../../contracts/out/', import.meta.url);
const artifact = (name: string) => {
  const json = JSON.parse(readFileSync(new URL(`${name}.sol/${name}.json`, ARTIFACTS), 'utf8'));
  return { abi: json.abi, bytecode: json.bytecode.object as Hex };
};
const anvilMissing = spawnSync('anvil', ['--version']).status !== 0;
const skipChain = anvilMissing
  ? 'anvil is not installed'
  : !existsSync(new URL('PocketModule.sol/PocketModule.json', ARTIFACTS))
    ? 'run forge build in contracts/ first'
    : false;

describe('readPocket against the PocketModule contract', { skip: skipChain }, () => {
  let stop = () => {};
  let rpcUrl = '';

  before(async () => {
    const port = await new Promise<number>((resolve) => {
      const probe = createServer().listen(0, () => {
        const { port } = probe.address() as { port: number };
        probe.close(() => resolve(port));
      });
    });
    const anvil = spawn('anvil', ['--port', String(port), '--silent'], { stdio: 'ignore' });
    stop = () => anvil.kill();
    rpcUrl = `http://127.0.0.1:${port}`;
    const client = createPublicClient({ chain: foundry, transport: http(rpcUrl) });
    for (let i = 0; ; i++) {
      if (await client.getChainId().catch(() => undefined)) break;
      if (i > 100) throw new Error('anvil did not start');
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });
  after(() => stop());

  test('reads balances, windows and freezes as the contract sees them', async () => {
    // anvil's first two default accounts: one acts as the vault (PocketModule keys pockets by msg.sender), one as
    // the agent.
    const safe = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
    const agent = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
    const wallet = (account: typeof safe) =>
      createWalletClient({ account, chain: foundry, transport: http(rpcUrl) }).extend(publicActions);
    const vault = wallet(safe);
    const test = createTestClient({ mode: 'anvil', chain: foundry, transport: http(rpcUrl) });
    const deploy = async (name: string) => {
      const { abi, bytecode } = artifact(name);
      const hash = await vault.deployContract({ abi, bytecode, args: [] });
      return (await vault.waitForTransactionReceipt({ hash })).contractAddress as Address;
    };
    const [pocketModule, token] = [await deploy('PocketModule'), await deploy('ERC20Mock')];
    const send = async (from: typeof vault, address: Address, abi: string[], functionName: string, args: unknown[]) =>
      from.waitForTransactionReceipt({
        hash: await from.writeContract({ address, abi: parseAbi(abi), functionName, args, chain: foundry, account: from.account }),
      });
    const cap = parseUnits('0.03', 6);
    const id = pocketId('research-agent');
    await send(vault, pocketModule, ['function setPocket(bytes32,address,address,uint96,uint32)'], 'setPocket', [
      id,
      agent.address,
      token,
      cap,
      15,
    ]);
    await send(vault, token, ['function mint(address,uint256)'], 'mint', [agent.address, parseUnits('0.01', 6)]);
    const ref = { pocketModule, safe: safe.address, id };

    let state = await readPocket(vault, ref);
    assert.equal(state.agent, agent.address);
    assert.equal(state.token, getAddress(token));
    assert.equal(state.cap, cap);
    assert.equal(state.period, 15);
    assert.equal(state.balance, parseUnits('0.01', 6));
    assert.equal(state.refillable, parseUnits('0.02', 6), 'up to the cap');
    assert.equal(state.frozen, false);

    // The agent quarantines its own pocket.
    const call = freezePocketCall(ref);
    const agentWallet = wallet(agent);
    await agentWallet.waitForTransactionReceipt({ hash: await agentWallet.sendTransaction({ ...call, chain: foundry }) });
    state = await readPocket(vault, ref);
    assert.equal(state.frozen, true);
    assert.equal(state.refillable, 0n);

    // A guard refuses this pocket: the mock token has no EIP-3009 authorizations, which x402 exact payments use.
    // (The demo runs the guard against real USDC and the PocketModule on a Base Sepolia fork.)
    await assert.rejects(
      createPocketPaymentGuard({ client: vault, pocket: ref, network: 'eip155:31337' }),
      /does not answer EIP-3009 authorizationState/,
    );
    await test.mine({ blocks: 1 });
  });
});
