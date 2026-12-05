// The pocket helpers: the x402 guard's signer against a pocket whose state the test controls, then readPocket against
// the real PocketModule on anvil (skipped without anvil or without `forge build` in contracts/).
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
  domainSeparator,
  getAddress,
  http,
  parseAbi,
  parseUnits,
  publicActions,
  recoverTypedDataAddress,
  zeroAddress,
  zeroHash,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  type AgentSigner,
  type PaymentRecord,
  type PaymentRequirementsLike,
  type PendingPayment,
  PocketGuardRefusal,
  type PocketReader,
  type TypedDataLike,
  createPocketPaymentGuard,
  freezePocketCall,
  pocketId,
  readPocket,
} from '../src/index.ts';

const NETWORK = 'eip155:8453';
const TOKEN = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' as Address;
// anvil's third default account: a throwaway key, for local signing only.
const agentAccount = privateKeyToAccount('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a');
const AGENT = agentAccount.address;
const MERCHANT = getAddress('0x000000000000000000000000000000000000beef');
const POCKET = {
  pocketModule: '0x0000000000000000000000000000000000000f00' as Address,
  safe: '0x0000000000000000000000000000000000005afe' as Address,
  id: pocketId('research-agent'),
};
const DOMAIN = { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: TOKEN };
const AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
};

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
  /** The token has no DOMAIN_SEPARATOR. */
  noDomain?: boolean;
  /** authorizationState reads fail. */
  nonceReadsFail?: boolean;
}

/** A pocket whose state the test sets; the reader answers the reads the guard makes. */
function fakePocket(state: PocketFake) {
  let now = BigInt(Math.floor(Date.now() / 1000));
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
      if (functionName === 'DOMAIN_SEPARATOR') {
        if (state.noDomain) throw new Error('execution reverted');
        return domainSeparator({ domain: DOMAIN });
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
    now: () => now,
    tick: (seconds: bigint) => (now += seconds),
    setBlock: (number: bigint) => (block = number),
  };
}

/** The agent's key, counting what it is asked to sign; `fail` makes it throw instead. */
function agentKey(options: { fail?: boolean } = {}) {
  const signed: TypedDataLike[] = [];
  const signer: AgentSigner = {
    address: AGENT,
    async signTypedData(typedData) {
      signed.push(typedData);
      if (options.fail) throw new Error('the signing service timed out');
      return agentAccount.signTypedData(typedData as Parameters<typeof agentAccount.signTypedData>[0]);
    },
  };
  return { signer, signed };
}

let nonces = 0;
type Changes = { domain?: Record<string, unknown>; message?: Record<string, unknown>; primaryType?: string; types?: Record<string, unknown> };
/** The typed data the exact EVM scheme asks its signer for: 10000 to the merchant, valid for 60 s of `now`. */
const authorization = (now: bigint, changes: Changes = {}): TypedDataLike => ({
  domain: { ...DOMAIN, ...changes.domain },
  types: changes.types ?? AUTHORIZATION_TYPES,
  primaryType: changes.primaryType ?? 'TransferWithAuthorization',
  message: {
    from: AGENT,
    to: MERCHANT,
    value: 10_000n,
    validAfter: 0n,
    validBefore: now + 60n,
    nonce: `0x${(++nonces).toString(16).padStart(64, '0')}`,
    ...changes.message,
  },
});

async function guarded(state: PocketFake, options: Record<string, unknown> = {}, key = agentKey()) {
  const pocket = fakePocket(state);
  const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, signer: key.signer, ...options });
  return { pocket, guard, key, sign: (changes?: Changes) => guard.signer.signTypedData(authorization(pocket.now(), changes)) };
}

const refusal = async (promise: Promise<unknown>): Promise<PocketGuardRefusal> => {
  try {
    await promise;
  } catch (err) {
    assert.ok(err instanceof PocketGuardRefusal, `not a refusal: ${err}`);
    return err;
  }
  assert.fail('it signed');
};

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

describe('the pocket payment guard', () => {
  test('signs an authorization the pocket can pay, exactly as checked, and holds it until the chain shows it used', async () => {
    const { guard, pocket, key, sign } = await guarded({ balance: 10_000n, used: new Set() });
    assert.equal(guard.signer.address, AGENT);
    const asked = authorization(pocket.now(), { domain: { salt: zeroHash }, message: { memo: 'ignored' } });
    const signature = await guard.signer.signTypedData(asked);
    // What was signed is the authorization rebuilt from the checked fields, nothing the caller added.
    const signed = key.signed[0];
    assert.deepEqual(Object.keys(signed.domain).sort(), ['chainId', 'name', 'verifyingContract', 'version']);
    assert.deepEqual(Object.keys(signed.message).sort(), ['from', 'nonce', 'to', 'validAfter', 'validBefore', 'value']);
    const signer = await recoverTypedDataAddress({ ...(signed as Parameters<typeof recoverTypedDataAddress>[0]), signature });
    assert.equal(signer, AGENT);
    assert.equal(guard.held(), 10_000n);

    // The merchant keeps it, or says it failed: nothing more is signed until the chain clears it.
    assert.match((await refusal(sign())).reason, /the pocket holds 10000 with 10000 held back/);
    pocket.state.used?.add(String(asked.message.nonce));
    await sign();
    assert.equal(guard.held(), 10_000n, 'the first cleared; the second is held');
  });

  test('refuses what it may not sign, whatever asks, and signs nothing for it', async () => {
    const { guard, pocket, key } = await guarded({ balance: 100_000n, cap: 100_000n }, { maxPerPayment: 50_000n, payees: [MERCHANT] });
    const now = pocket.now();
    const cases: [Changes, RegExp][] = [
      [{ primaryType: 'Permit' }, /EIP-3009 transfer authorizations only, not Permit/],
      [{ primaryType: 'ReceiveWithAuthorization' }, /not ReceiveWithAuthorization/],
      [{ types: { TransferWithAuthorization: AUTHORIZATION_TYPES.TransferWithAuthorization.slice(0, 5) } }, /not typed as EIP-3009/],
      [{ domain: { chainId: 1 } }, /it is for chain 1, the pocket on 8453/],
      [{ domain: { verifyingContract: '0x0000000000000000000000000000000000000001' } }, /not the pocket’s token/],
      [{ domain: { name: 'Fake Coin' } }, /EIP-712 domain \(Fake Coin, version 2\) is not the token’s/],
      [{ message: { from: MERCHANT } }, /not the pocket’s agent/],
      [{ message: { value: 0n } }, /it moves nothing/],
      [{ message: { value: 50_001n } }, /the payment of 50001 is above the limit of 50000/],
      [{ message: { to: '0x000000000000000000000000000000000000dEaD' } }, /is not allowed/],
      [{ message: { nonce: '0x1234' } }, /no 32-byte nonce/],
      [{ message: { validBefore: now + 361n } }, /beyond 300 s of the chain's time \d+ \(is the agent's clock ahead\?\)/],
      [{ message: { validBefore: now } }, /void at once.*is the agent's clock behind\?/],
    ];
    for (const [changes, reason] of cases) {
      const refused = await refusal(guard.signer.signTypedData(authorization(now, changes)));
      assert.match(refused.reason, reason);
      assert.equal(refused.final, true);
    }
    assert.equal(key.signed.length, 0, 'the key was never asked');
    assert.equal(guard.held(), 0n);
  });

  test('signs one of two payments asked at once against one balance', async () => {
    const { guard, key, sign } = await guarded({ balance: 10_000n });
    const results = await Promise.allSettled([sign(), sign()]);
    assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
    assert.equal(key.signed.length, 1);
    assert.equal(guard.held(), 10_000n);
  });

  test('holds what it let through even when the key fails, since a signature may exist', async () => {
    const key = agentKey({ fail: true });
    const { guard, sign } = await guarded({ balance: 30_000n }, {}, key);
    await assert.rejects(sign(), /the signing service timed out/);
    assert.equal(guard.held(), 10_000n);
    assert.equal(guard.checkpoint().pending.length, 1);
  });

  test('signs nothing while the pocket is frozen or short, and says when it can pay again', async () => {
    const { guard, pocket, sign } = await guarded({ balance: 30_000n, frozen: true });
    let refused = await refusal(sign());
    assert.match(refused.reason, /the pocket is frozen/);
    assert.equal(refused.final, true);
    pocket.state.frozen = false;
    pocket.state.safeFrozen = true;
    assert.match((await refusal(sign())).reason, /frozen/);
    pocket.state.safeFrozen = false;
    pocket.state.balance = 5_000n;
    refused = await refusal(sign());
    assert.match(refused.reason, /the pocket holds 5000, the payment needs 10000; the next window opens in \d+ s/);
    assert.equal(refused.final, false);
    pocket.state.refillable = 25_000n;
    assert.match((await refusal(sign())).reason, /a refill of 25000 is due now/);
    assert.match((await refusal(sign({ message: { value: 30_001n } }))).reason, /above its cap of 30000, which no refill exceeds/);
    assert.equal(guard.held(), 0n);
  });

  test('can wait for a refill below the cap, and gives up at its deadline', async () => {
    const { guard, pocket, sign } = await guarded({ balance: 0n }, { waitForRefillMs: 1_000, pollMs: 50 });
    setTimeout(() => {
      pocket.state.balance = 30_000n;
    }, 200);
    await sign();
    assert.equal(guard.held(), 10_000n);
    const started = Date.now();
    pocket.state.balance = 10_000n;
    await refusal(sign());
    assert.ok(Date.now() - started >= 900, 'it waited');
  });

  test('holds a payment until it expires by the chain’s time, whatever the merchant says', async () => {
    const { guard, pocket, sign } = await guarded({ balance: 10_000n, used: new Set() });
    await sign();
    pocket.tick(59n);
    assert.match((await refusal(sign())).reason, /held back/);
    pocket.tick(1n); // validBefore reached: the authorization can no longer be used
    await sign();
    assert.equal(guard.held(), 10_000n);
  });

  test('never reads the pocket at a block before one it has seen', async () => {
    const pocket = fakePocket({ balance: 10_000n, used: new Set() });
    const first = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, signer: agentKey().signer });
    const p1 = authorization(pocket.now());
    await first.signer.signTypedData(p1);
    // P1 settles at block 101; a lagging node then answers with block 100, where the balance still holds P1's funds.
    const balanceAt = new Map([[100n, 10_000n], [101n, 0n]]);
    const reads: bigint[] = [];
    const lagging: PocketReader = {
      ...pocket.reader,
      async readContract(args) {
        if (args.blockNumber !== undefined) reads.push(args.blockNumber);
        if (args.functionName === 'balanceOf') return balanceAt.get(args.blockNumber ?? 101n);
        if (args.functionName === 'authorizationState' && args.args?.[1] !== zeroHash) return (args.blockNumber ?? 101n) >= 101n;
        return pocket.reader.readContract(args);
      },
    };
    const behind = await createPocketPaymentGuard({
      client: lagging,
      pocket: POCKET,
      network: NETWORK,
      signer: agentKey().signer,
      checkpoint: first.checkpoint(),
    });
    pocket.setBlock(101n);
    assert.match((await refusal(behind.signer.signTypedData(authorization(pocket.now())))).reason, /holds 0/);
    assert.equal(behind.held(), 0n, 'P1 settled');
    pocket.setBlock(100n); // the lagging node
    assert.match((await refusal(behind.signer.signTypedData(authorization(pocket.now())))).reason, /holds 0/, 'read at 101 again');
    assert.equal(reads.at(-1), 101n);
  });

  test('carries what it holds over to a new guard, and caps how many payments are outstanding', async () => {
    const { guard, pocket, sign } = await guarded({ balance: 100_000n, cap: 100_000n }, { maxPending: 2 });
    await sign();
    await sign();
    assert.match((await refusal(sign())).reason, /2 payments are not settled yet, the most the guard lets out at once/);
    const checkpoint = guard.checkpoint();
    assert.deepEqual(checkpoint.pending.map((p) => [p.amount, p.payTo]), [[10_000n, MERCHANT], [10_000n, MERCHANT]]);
    assert.equal(checkpoint.block.number, 100n);
    assert.equal(checkpoint.agent, AGENT);

    pocket.state.balance = 20_000n;
    // Kept as JSON across the restart: bigints written as decimal strings.
    const saved = JSON.parse(JSON.stringify(checkpoint, (_, value) => (typeof value === 'bigint' ? value.toString() : value)));
    const restarted = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK, signer: agentKey().signer, checkpoint: saved });
    assert.equal(restarted.held(), 20_000n);
    assert.match((await refusal(restarted.signer.signTypedData(authorization(pocket.now())))).reason, /with 20000 held back/);

    const [entry] = checkpoint.pending;
    const base = { client: pocket.reader, pocket: POCKET, network: NETWORK, signer: agentKey().signer };
    for (const [changed, error] of [
      [{ pending: [{ ...entry, nonce: '0x12' }] }, /not 32 bytes/],
      [{ pending: [{ ...entry, amount: -20_000n }] }, /not a whole number/],
      [{ pending: [{ ...entry, amount: '0x10' }] }, /not a whole number/],
      [{ pending: [{ ...entry, amount: '010' }] }, /not a whole number/],
      [{ pending: [{ ...entry, amount: 0n }] }, /has no amount/],
      [{ pending: [entry, entry] }, /appears twice/],
      [{ network: 'eip155:1' }, /another pocket or network/],
      [{ pocket: { ...POCKET, safe: '0x0000000000000000000000000000000000000bad' } }, /another pocket or network/],
      [{ pocket: { ...POCKET, id: pocketId('trading-agent') } }, /another pocket or network/],
      [{ network: undefined, pocket: undefined }, /an older format/],
      [{ agent: '0x0000000000000000000000000000000000000bad' }, /the pocket's agent is now/],
    ] as const) {
      await assert.rejects(createPocketPaymentGuard({ ...base, checkpoint: { ...checkpoint, ...changed } as never }), error);
    }
  });

  test('lets a payee hold only a few payments that are not settled', async () => {
    const { sign } = await guarded({ balance: 100_000n, cap: 100_000n }, { maxPendingPerPayee: 2 });
    await sign({ message: { value: 1n } });
    await sign({ message: { value: 1n } });
    assert.match(
      (await refusal(sign({ message: { value: 1n } }))).reason,
      new RegExp(`2 payments to ${MERCHANT} are not settled yet, the most the guard lets out to one payee`),
    );
    await sign({ message: { to: getAddress('0x000000000000000000000000000000000000cafe') } });
  });

  test('checks the chain, the token, the key and its options when it is made', async () => {
    const make = (state: PocketFake, options: Record<string, unknown> = {}) =>
      createPocketPaymentGuard({ client: fakePocket(state).reader, pocket: POCKET, network: NETWORK, signer: agentKey().signer, ...options });
    await assert.rejects(make({ balance: 0n, chainId: 1 }), /the client reads chain 1, but the guard is for eip155:8453/);
    await assert.rejects(make({ balance: 0n, noEip3009: true }), /does not answer EIP-3009 authorizationState/);
    await assert.rejects(make({ balance: 0n, token: zeroAddress }), /native coin/);
    await assert.rejects(make({ balance: 0n, agent: MERCHANT }), /the signer is 0x.*, but the pocket's agent is 0x/);
    for (const [options, error] of [
      [{ waitForRefillMs: Number.NaN }, /waitForRefillMs must be/],
      [{ waitForRefillMs: -1 }, /waitForRefillMs must be/],
      [{ pollMs: Number.NaN }, /pollMs must be/],
      [{ maxValiditySeconds: 0 }, /maxValiditySeconds must be/],
      [{ maxPerPayment: Number.NaN }, /maxPerPayment must be a bigint/],
      [{ payees: ['nowhere'] }, /payees must be a list of addresses/],
      [{ signer: { address: AGENT } }, /signer must be the agent's key/],
      [{ persist: 'file.json' }, /persist must be a function/],
    ] as const) {
      await assert.rejects(make({ balance: 0n }, options), error);
    }
    // Every authorization is checked against the token's own EIP-712 domain: a token that does not give it, or an
    // RPC failing to read it, makes no guard rather than one that skips the check.
    await assert.rejects(make({ balance: 0n, noDomain: true }), /does not answer DOMAIN_SEPARATOR/);
  });

  test('holds one nonce however it is spelled', async () => {
    const { guard, pocket, key } = await guarded({ balance: 100_000n, cap: 100_000n });
    // Hex letters, so that the spellings differ; the token reads both as the same 32 bytes.
    const lower = `0x${'ab'.repeat(32)}` as Hex;
    const upper = `0x${'AB'.repeat(32)}` as Hex;
    const asking = (nonce: Hex) => authorization(pocket.now(), { message: { nonce } });
    await guard.signer.signTypedData(asking(upper));
    assert.match((await refusal(guard.signer.signTypedData(asking(lower)))).reason, /its nonce is already held/);
    assert.equal(key.signed.length, 1);
    assert.equal(guard.checkpoint().pending[0].nonce, lower);

    // A checkpoint is read the same way: a hold restored in another spelling is the same hold, and one nonce listed
    // in two spellings is refused.
    const checkpoint = guard.checkpoint();
    const [entry] = checkpoint.pending;
    const base = { client: pocket.reader, pocket: POCKET, network: NETWORK, signer: agentKey().signer };
    const restored = await createPocketPaymentGuard({ ...base, checkpoint: { ...checkpoint, pending: [{ ...entry, nonce: upper }] } });
    assert.equal(restored.checkpoint().pending[0].nonce, lower);
    assert.match((await refusal(restored.signer.signTypedData(asking(lower)))).reason, /its nonce is already held/);
    await assert.rejects(
      createPocketPaymentGuard({ ...base, checkpoint: { ...checkpoint, pending: [entry, { ...entry, nonce: upper }] } }),
      /appears twice/,
    );
  });

  test('clears every settled authorization in one look, however many it holds', async () => {
    const { guard, pocket } = await guarded({ balance: 200_000n, cap: 200_000n, used: new Set() }, { maxPendingPerPayee: 64 });
    const nonces: string[] = [];
    for (let i = 0; i < 20; i++) {
      const next = authorization(pocket.now());
      await guard.signer.signTypedData(next);
      nonces.push(String(next.message.nonce));
    }
    assert.equal(guard.held(), 200_000n);
    for (const nonce of nonces) pocket.state.used?.add(nonce);
    await guard.signer.signTypedData(authorization(pocket.now()));
    assert.equal(guard.held(), 10_000n, 'all twenty cleared, past the reads of eight at a time');
  });

  test('saves what it holds before the key signs, and signs nothing it could not save', async () => {
    const events: string[] = [];
    const saved: unknown[] = [];
    const key = agentKey();
    const original = key.signer.signTypedData.bind(key.signer);
    key.signer.signTypedData = async (typedData) => {
      events.push('signed');
      return original(typedData);
    };
    let failing = false;
    const persist = async (checkpoint: unknown) => {
      if (failing) throw new Error('the disk is full');
      events.push('saved');
      saved.push(checkpoint);
    };
    const { guard, sign } = await guarded({ balance: 30_000n }, { persist }, key);
    await sign();
    assert.deepEqual(events, ['saved', 'signed']);
    assert.equal((saved[0] as { pending: unknown[] }).pending.length, 1);
    failing = true;
    const refused = await refusal(sign());
    assert.match(refused.reason, /what the guard holds could not be saved: the disk is full/);
    assert.equal(refused.final, false);
    assert.equal(guard.held(), 10_000n, 'only the first is held');
    assert.deepEqual(events, ['saved', 'signed']);
  });

  test('a restored guard reads no block older than its checkpoint, even from a node behind it', async () => {
    const pocket = fakePocket({ balance: 30_000n });
    const reads: bigint[] = [];
    const behind: PocketReader = {
      ...pocket.reader,
      async readContract(args) {
        if (args.blockNumber !== undefined) reads.push(args.blockNumber);
        return pocket.reader.readContract(args);
      },
    };
    const checkpoint = {
      network: NETWORK,
      pocket: POCKET,
      agent: AGENT,
      pending: [],
      block: { number: 105n, timestamp: pocket.now() }, // the node answers with block 100
    };
    const guard = await createPocketPaymentGuard({ client: behind, pocket: POCKET, network: NETWORK, signer: agentKey().signer, checkpoint });
    await guard.signer.signTypedData(authorization(pocket.now()));
    assert.ok(reads.length > 0 && reads.every((block) => block === 105n), `reads at ${reads.join(', ')}`);
    assert.equal(guard.checkpoint().block.number, 105n);
  });

  test('keeps only the requirements this pocket may pay, so the client picks one the signer will sign', async () => {
    const { guard } = await guarded({ balance: 30_000n }, { maxPerPayment: 20_000n, payees: [MERCHANT] });
    const ok = requirement();
    const refused = [
      requirement({ network: 'eip155:1' }),
      requirement({ asset: '0x0000000000000000000000000000000000000001' }),
      requirement({ amount: '20001' }),
      requirement({ amount: '010000' }),
      requirement({ payTo: '0x0000000000000000000000000000000000000002' }),
      requirement({ scheme: 'batch-settlement' }),
      requirement({ extra: { assetTransferMethod: 'permit2' } }),
      requirement({ maxTimeoutSeconds: 315_576_000 }),
    ];
    assert.deepEqual(guard.policy(2, [ok, ...refused]), [ok]);
    assert.deepEqual(guard.policy(2, refused), refused, 'none qualifies: all kept, for the signer to refuse with the reason');
    assert.deepEqual(guard.policy(1, [ok]), [ok], 'x402 v1 is left to the signer, which checks what is signed');
  });

  test('reports each payment, whatever the merchant answers, and never throws; reporting holds nothing', async () => {
    const payments: PaymentRecord[] = [];
    const { guard, pocket } = await guarded({ balance: 30_000n }, { onPayment: (p: PaymentRecord) => void payments.push(p) });
    const tx = `0x${'ab'.repeat(32)}` as Hex;
    const auth = (value: string) => ({
      from: AGENT,
      to: MERCHANT,
      value,
      validAfter: '0',
      validBefore: String(pocket.now() + 60n),
      nonce: `0x${(++nonces).toString(16).padStart(64, '0')}`,
    });
    const paid = { x402Version: 2, accepted: requirement(), payload: { authorization: auth('10000'), signature: '0x' } };
    await guard.afterPayment({ paymentPayload: paid, requirements: requirement(), settleResponse: { success: true, transaction: tx } });
    assert.equal(guard.held(), 0n, 'a payload reported to the hook proves nothing: the guard holds what its signer signed');
    const seven = { x402Version: 2, accepted: requirement({ amount: '7' }), payload: { authorization: auth('7'), signature: '0x' } };
    const hostile = { success: false, transaction: 'not a hash', errorReason: 'invalid_exact_evm_insufficient_balance' };
    await guard.afterPayment({ paymentPayload: seven, requirements: requirement({ amount: '7' }), settleResponse: hostile });
    await guard.afterPayment({
      paymentPayload: { x402Version: 2, accepted: requirement(), payload: { authorization: null } },
      requirements: requirement({ amount: 'nonsense', payTo: 'nowhere' }),
      settleResponse: { success: true, amount: null } as never,
    });
    assert.deepEqual(payments.slice(0, 2), [
      { settled: true, amount: 10_000n, payTo: MERCHANT, asset: TOKEN, network: NETWORK, nonce: paid.payload.authorization.nonce, transaction: tx, reason: undefined },
      {
        settled: false,
        amount: 7n,
        payTo: MERCHANT,
        asset: TOKEN,
        network: NETWORK,
        nonce: seven.payload.authorization.nonce,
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
      const { guard: quiet } = await guarded({ balance: 30_000n }, { onPayment });
      await quiet.afterPayment({ paymentPayload: paid, requirements: requirement(), settleResponse: { success: true, transaction: tx } });
    }
  });

  test('installs its policy and response hook once', async () => {
    const { guard } = await guarded({ balance: 30_000n });
    const registered: string[] = [];
    const client = {
      registerPolicy: (policy: unknown) => (registered.push(policy === guard.policy ? 'policy' : '?'), client),
      onPaymentResponse: (hook: unknown) => (registered.push(hook === guard.afterPayment ? 'response' : '?'), client),
    };
    assert.equal(guard.install(client), client);
    assert.equal(guard.install(client), client);
    assert.deepEqual(registered, ['policy', 'response'], 'installed once');
    const { guard: another } = await guarded({ balance: 30_000n });
    assert.throws(() => another.install(client), /another pocket guard is installed/);
  });

  test('refuses a pocket that does not exist, or one that goes away, at once', async () => {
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
    const { pocket, sign } = await guarded({ balance: 0n }, { waitForRefillMs: 2_000 });
    pocket.state.agent = zeroAddress; // the vault removed the pocket
    const started = Date.now();
    const refused = await refusal(sign());
    assert.match(refused.reason, /has no pocket/);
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
      createPocketPaymentGuard({ client: vault, pocket: ref, network: 'eip155:31337', signer: agent }),
      /does not answer EIP-3009 authorizationState/,
    );
    await test.mine({ blocks: 1 });
  });
});
