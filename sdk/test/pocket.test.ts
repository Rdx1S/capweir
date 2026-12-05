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
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  type PaymentPayloadLike,
  type PaymentRecord,
  type PaymentRequirementsLike,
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
}

/** A pocket whose state the test sets; the reader answers the reads the guard makes. */
function fakePocket(state: PocketFake) {
  let now = BigInt(Math.floor(Date.now() / 1000)); // signed payments expire by the wall clock
  const reader: PocketReader = {
    getChainId: async () => state.chainId ?? 8453,
    async getBlock() {
      return { number: 1n, timestamp: now };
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
      if (functionName === 'authorizationState') return state.used?.has(String(args?.[1])) ?? false;
      throw new Error(`unexpected read ${functionName}`);
    },
    async getBalance() {
      return 0n;
    },
  };
  return { reader, state, tick: (seconds: bigint) => (now += seconds), now: () => now };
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

/** Approves `r`, then reports it signed, as the x402 client does around the scheme. */
async function pay(guard: PocketPaymentGuard, r: PaymentRequirementsLike, changes?: Record<string, string>) {
  const verdict = await guard.beforePayment({ paymentRequired: V2, selectedRequirements: r });
  if (verdict) return verdict;
  const paymentPayload = signedFor(r, changes);
  await guard.afterPaymentCreation({ selectedRequirements: r, paymentPayload });
  return paymentPayload;
}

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
      [requirement({ asset: '0x0000000000000000000000000000000000000001' }), /the pocket holds 0x8335/.source],
      [requirement({ amount: '20001' }), 'the payment of 20001 is above the limit of 20000'],
      [requirement({ payTo: '0x0000000000000000000000000000000000000002' }), /is not allowed/.source],
      [requirement({ amount: 'lots' }), 'the payment has no amount'],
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
      assert.match(String(verdict?.reason), new RegExp(reason.replace(/[()]/g, '\\$&')));
    }
    assert.deepEqual(await guard.beforePayment({ paymentRequired: { x402Version: 1 }, selectedRequirements: ok }), {
      abort: true,
      reason: 'the guard pays x402 v2 payments only, not version 1',
    });
    assert.equal(guard.held(), 0n, 'nothing refused is held');
  });

  test('checks the chain it reads and the pocket it pays from', async () => {
    const pocket = fakePocket({ balance: 30_000n, chainId: 1 });
    await assert.rejects(
      createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK }),
      /reads chain 1, but the guard is for eip155:8453/,
    );
    pocket.state.chainId = 8453;
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    pocket.state.token = '0x0000000000000000000000000000000000000001';
    assert.match(String(((await pay(guard, requirement())) as { reason?: string }).reason), /changed its agent or token/);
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
    assert.equal(await ask(), undefined);
    await guard.afterPaymentFailure({ selectedRequirements: requirement() }); // another object: nothing released
    assert.equal(guard.held(), 10_000n);

    pocket.state.balance = 4_000n;
    pocket.state.used = new Set();
    assert.deepEqual(await ask(), {
      abort: true,
      reason:
        'the pocket holds 4000 with 10000 held back for signed payments not yet settled, the payment needs 10000; the next window opens in 10 s',
    });
    pocket.state.refillable = 26_000n;
    assert.match(String((await ask())?.reason), /a refill of 26000 is due now$/);

    pocket.state.safeFrozen = true;
    assert.deepEqual(await ask(), {
      abort: true,
      reason: 'the pocket is frozen: no payment until the vault owners unfreeze it',
    });
  });

  test('refuses at once a payment above the cap, and can wait for a refill below it', async () => {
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
    assert.equal(
      aboveCap?.reason,
      'the pocket holds 0, and the payment of 40000 is above its cap of 30000, which no refill exceeds',
    );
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

  test('holds each approved payment until the chain shows it used or expired', async () => {
    const pocket = fakePocket({ balance: 10_000n, used: new Set() });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    const ask = (r: PaymentRequirementsLike) => guard.beforePayment({ paymentRequired: V2, selectedRequirements: r });

    // Two payments at once against one balance: one is approved.
    const [a, b] = [requirement(), requirement()];
    const verdicts = await Promise.all([ask(a), ask(b)]);
    assert.deepEqual(verdicts.map((v) => v?.abort ?? false).sort(), [false, true]);
    const approved = verdicts[0] === undefined ? a : b;
    const paid = signedFor(approved);
    await guard.afterPaymentCreation({ selectedRequirements: approved, paymentPayload: paid });
    assert.equal(guard.held(), 10_000n);

    // The merchant keeps the signed payment and says it failed: it stays held, so nothing more is signed.
    await guard.afterPayment({ paymentPayload: paid, requirements: approved, settleResponse: { success: false, errorReason: 'oops' } });
    assert.match(String((await ask(requirement()))?.reason), /with 10000 held back for signed payments not yet settled/);

    // It settles later, after a refill: the nonce is used and the balance shows it, so the hold clears.
    pocket.state.used?.add((paid.payload.authorization as { nonce: string }).nonce);
    pocket.state.balance = 20_000n;
    const next = requirement();
    assert.equal(await ask(next), undefined);
    await guard.afterPaymentCreation({ selectedRequirements: next, paymentPayload: signedFor(next) });
    assert.equal(guard.held(), 10_000n, 'only the new payment is held');

    // One the merchant never settles stops counting once the chain passes its validBefore.
    pocket.state.balance = 10_000n;
    assert.match(String((await ask(requirement()))?.reason), /held back for signed payments/);
    pocket.tick(120n);
    assert.equal(await ask(requirement()), undefined, 'expired: no longer held');
    assert.equal(guard.held(), 10_000n, 'only the payment just approved');
  });

  test('stops a signed payment that is not the one approved', async () => {
    const pocket = fakePocket({ balance: 30_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    const tampered: [Record<string, string>, RegExp][] = [
      [{ value: '9999999' }, /it moves 9999999, not the approved 10000/],
      [{ to: '0x0000000000000000000000000000000000000002' }, /it pays 0x0000000000000000000000000000000000000002/],
      [{ from: '0x0000000000000000000000000000000000000003' }, /not the pocket’s agent/],
      [{ validBefore: String(Math.floor(Date.now() / 1000) + 315_576_000) }, /beyond 300 s/],
      [{ nonce: '0x1234' }, /no 32-byte nonce/],
    ];
    for (const [changes, reason] of tampered) {
      await assert.rejects(pay(guard, requirement(), changes), reason);
      assert.equal(guard.held(), 0n, 'the hold of a stopped payment is released');
    }
    const r = requirement();
    assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: r }), undefined);
    const permit2: PaymentPayloadLike = {
      x402Version: 2,
      accepted: { ...r, extra: { assetTransferMethod: 'permit2' } },
      payload: { permit2Authorization: {}, signature: '0x' },
    };
    await assert.rejects(guard.afterPaymentCreation({ selectedRequirements: r, paymentPayload: permit2 }), /not an EIP-3009/);
    await assert.rejects(
      guard.afterPaymentCreation({ selectedRequirements: requirement(), paymentPayload: signedFor(requirement()) }),
      /approved no such payment/,
    );
    const approved = await pay(guard, requirement());
    assert.equal((approved as PaymentPayloadLike).x402Version, 2);
    assert.equal(guard.held(), 10_000n);
  });

  test('releases the hold of a payment that was never signed', async () => {
    const pocket = fakePocket({ balance: 10_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    const r = requirement();
    assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: r }), undefined);
    assert.equal(guard.held(), 10_000n);
    await guard.afterPaymentFailure({ selectedRequirements: r });
    assert.equal(guard.held(), 0n);
    assert.equal(await guard.beforePayment({ paymentRequired: V2, selectedRequirements: requirement() }), undefined);
  });

  test('reports each payment, whatever the merchant answers, and never throws', async () => {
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
    const hostile = { success: false, transaction: 'not a hash', errorReason: 'invalid_exact_evm_insufficient_balance', amount: '0.0001' };
    await guard.afterPayment({ paymentPayload: signedFor(requirement({ amount: '7' })), requirements: requirement({ amount: '7' }), settleResponse: hostile });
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
        nonce: (payments[1] as PaymentRecord).nonce,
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

  test('installs its policy and hooks on an x402 client', async () => {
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
    const client = {
      registerPolicy: (policy: unknown) => (registered.push(hooks.get(policy) ?? '?'), client),
      onBeforePaymentCreation: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      onAfterPaymentCreation: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      onPaymentCreationFailure: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
      onPaymentResponse: (hook: unknown) => (registered.push(hooks.get(hook) ?? '?'), client),
    };
    assert.equal(guard.install(client), client);
    assert.deepEqual(registered, ['policy', 'before', 'created', 'failed', 'response']);
  });

  test('refuses a pocket that does not exist, or one of native coin', async () => {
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

    // A guard on this pocket signs nothing now.
    const guard = await createPocketPaymentGuard({ client: vault, pocket: ref, network: 'eip155:31337' });
    const verdict = await guard.beforePayment({
      paymentRequired: V2,
      selectedRequirements: { ...requirement({ network: 'eip155:31337', asset: token, amount: '1' }) },
    });
    assert.match(String(verdict?.reason), /frozen/);
    await test.mine({ blocks: 1 });
  });
});
